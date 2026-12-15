// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build windows && amd64

package winstub

import (
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// ptrace (ADR 0060). The Sentry implements ptrace; the platform keeps what a tracer
// sees and does in the guest's terms:
//   - reads see the guest's bytes already (the Sentry's memory; patches are in the
//     copies the stub runs);
//   - a tracer's write to code reaches the copy: mm unmaps the pages and the next
//     fetch patches them again, with the bytes the tracer wrote kept as written and
//     out of every patch (CodeWritten, tracerBytes);
//   - an int3 stops with rip after it, as on Linux;
//   - a single step stops at the next guest instruction: the steps through the
//     stub's own code (the restore of the registers, veneers, the %fs repair) are
//     not reported (stepTrap).

// PrepareForPtrace implements platform.AddressSpace.PrepareForPtrace. Nothing to
// undo: the patches stay (a syscall cannot run unpatched on Windows) and are kept
// out of the tracer's view.
func (as *addressSpace) PrepareForPtrace(ctx context.Context, mm platform.MemoryManager) error {
	return nil
}

// tracerByte is a byte of code a tracer wrote (now) over the guest's (orig).
type tracerByte struct{ orig, now byte }

// CodeWritten implements platform.CodeWriteObserver.CodeWritten.
func (as *addressSpace) CodeWritten(addr hostarch.Addr, old, new []byte) {
	debugf("tracer wrote %#x: % x over % x", addr, new, old)
	as.mu.Lock()
	defer as.mu.Unlock()
	for i := range new {
		a := uint64(addr) + uint64(i)
		b, ok := as.tracer[a]
		switch {
		case ok && new[i] == b.orig:
			delete(as.tracer, a) // put back
		case ok:
			as.tracer[a] = tracerByte{b.orig, new[i]}
		case old[i] != new[i]:
			if as.tracer == nil {
				as.tracer = map[uint64]tracerByte{}
			}
			as.tracer[a] = tracerByte{old[i], new[i]}
		}
	}
}

// hasTracerBytes reports whether content, the text at lo, holds a byte a tracer
// wrote. The caller holds as.mu.
func (as *addressSpace) hasTracerBytes(lo uint64, content []byte) bool {
	for a, b := range as.tracer {
		if a >= lo && a-lo < uint64(len(content)) && content[a-lo] == b.now {
			return true
		}
	}
	return false
}

// tracerBytes prepares buf, text at base about to be patched, for the bytes a
// tracer wrote in it (a bytes it still holds): it puts the guest's bytes back,
// so that the decoder finds the guest's instructions, and returns keep with the
// tracer's bytes added, so that no patch covers them. undo writes the tracer's
// bytes again. The caller holds as.mu.
func (as *addressSpace) tracerBytes(buf []byte, base uint64, keep []rng) ([]rng, func()) {
	if len(as.tracer) == 0 {
		return keep, func() {}
	}
	type put struct {
		off int
		b   byte
	}
	var undo []put
	for a, b := range as.tracer {
		if a < base || a-base >= uint64(len(buf)) || buf[a-base] != b.now {
			continue
		}
		off := int(a - base)
		buf[off] = b.orig
		undo = append(undo, put{off, b.now})
		keep = append(keep, rng{uint64(off), uint64(off + 1)})
	}
	return keep, func() {
		for _, p := range undo {
			buf[p.off] = p.b
		}
	}
}

const eflagsTF = 0x100 // trap flag: a single step

// stepState is what the platform knows of a thread it resumed with the trap flag
// set (PTRACE_SINGLESTEP, or the guest's own popf).
type stepState struct {
	armed bool
	// skip: the next trap at a guest address comes before the guest instruction
	// there ran (the stub's register restore or the %fs repair routine ended in a
	// jump to it): it is not reported. Not set when the thread resumes from a
	// system call: the trap after the restore is the step over the syscall.
	skip bool
}

// armStep records how the thread t resumes with flags.
func (t *thread) armStep(flags uint64) {
	t.step = stepState{}
	if flags&eflagsTF != 0 {
		t.step = stepState{armed: true, skip: t.lastKind != reqSyscall}
	}
}

// guestVisible reports whether rip is in the guest's address range, not in the
// stub's own code, veneers or thread pages.
func (as *addressSpace) guestVisible(rip uint64) bool {
	if rip < stubasm.GuestMin || rip >= stubasm.CtlBase {
		return false
	}
	return !as.p.fsRewrite || rip < stubasm.FSBig || rip >= stubasm.FSBig+stubasm.FSBigSize
}

// stepTrap handles a single-step exception of the thread t at rip. It reports
// false if the step is the guest's to see; otherwise the thread continues, with
// the trap flag set for the next instruction, or without it into the syscall
// trampoline, whose request ends the step.
func (as *addressSpace) stepTrap(t *thread, ctx *ctxBuf, rip uint64) bool {
	if !t.step.armed {
		return false
	}
	debugf("single step at %#x (thread %d, skip %v)", rip, t.idx, t.step.skip)
	fl := (*uint32)(ptr(ctx.base() + ctxEFlagsOff))
	switch {
	case rip == stubasm.StubCode+stubasm.OffTramp:
		*fl &^= eflagsTF
		as.setClass("single step: into the syscall trampoline")
	case !as.guestVisible(rip):
		*fl |= eflagsTF
		as.setClass("single step: in the stub's code")
	case t.step.skip:
		t.step.skip = false
		*fl |= eflagsTF
		as.setClass("single step: at the resume address")
	default:
		t.step = stepState{}
		return false
	}
	ctx.set(t.hThread)
	return true
}
