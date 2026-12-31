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
	"unsafe"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"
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
//     stub's own code (the restore of the registers, veneers) are not reported
//     (stepTrap); natively, an %fs instruction whose base was lost runs in a step
//     veneer (stepFS).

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
		case old[i] == 0xCC:
			// An int3 the address space did not see written: a breakpoint inherited
			// through fork, which the tracer takes out of the child. The new byte is
			// the guest's.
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
	// fsInt3, fsNext: the int3 that ends the thread's step veneer (stepFS) and
	// the guest address after the instruction it runs.
	fsInt3, fsNext uint64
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
	return as.fbigSec == 0 || rip < stubasm.FSBig || rip >= stubasm.FSBig+stubasm.FSBigSize // (the big %fs veneer area, when there is one)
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
	ctx.set(t.hThread, "step trap")
	return true
}

// stepFS runs the %fs instruction at rip of a single-stepped thread whose %fs
// base was lost (native mode). The repair routine cannot help: every debug event
// may drop the base again, and a step makes one before each instruction. So the
// instruction runs without the trap flag in the thread's step veneer: the repair
// routine's reload of the base, a copy of the instruction, int3. The int3 ends the
// step after the instruction (stepFSDone). An instruction the veneer cannot run
// (a branch, a rip-relative operand) runs without the trap flag and the step
// ends at the thread's next stop.
func (as *addressSpace) stepFS(t *thread, ctx *ctxBuf, rip uint64) {
	fl := (*uint32)(ptr(ctx.base() + ctxEFlagsOff))
	*fl &^= eflagsTF
	if v := t.addr + stubasm.PgDyn; t.step.fsInt3 != 0 && rip >= v && rip < t.step.fsInt3 {
		// The base was lost again inside the veneer: run it again from its start,
		// which reloads it.
		*ctx.u64(ctxRipOff) = v
		ctx.set(t.hThread, "step fs")
		return
	}
	b, ok := as.readStub(rip, 16)
	var in x86asm.Inst
	var err error
	if ok {
		in, err = x86asm.Decode(b, 64)
	}
	r, simple := parseFS(b)
	simple = simple && !r.addr32
	code := stubasm.RepairCode(t.addr, stubasm.PgFS)
	code = code[:len(code)-6] // (without its jump back)
	if !ok || err != nil || !simple || in.Op == x86asm.JMP || in.Op == x86asm.CALL || in.Op == x86asm.LJMP || in.Op == x86asm.LCALL || len(code)+in.Len+1 > stubasm.PgDynSize {
		debugf("single step over the %%fs instruction at %#x: not in a veneer (thread %d)", rip, t.idx)
		t.step = stepState{}
		*t.u64(stubasm.PgRetRIP) = rip
		*ctx.u64(ctxRipOff) = t.addr + stubasm.PgRepair
		ctx.set(t.hThread, "step fs")
		return
	}
	code = append(append(code, b[:in.Len]...), 0xCC)
	copy(unsafe.Slice((*byte)(unsafe.Add(t.page, stubasm.PgDyn)), len(code)), code)
	t.step.fsInt3 = t.addr + stubasm.PgDyn + uint64(len(code)) - 1
	t.step.fsNext = rip + uint64(in.Len)
	as.setClass("single step: %%fs instruction in the step veneer")
	*ctx.u64(ctxRipOff) = t.addr + stubasm.PgDyn
	ctx.set(t.hThread, "step fs")
}

// stepFSDone handles the int3 at excAddr if it ends the thread's step veneer:
// the step is reported at the guest instruction after the one the veneer ran.
func (as *addressSpace) stepFSDone(t *thread, ctx *ctxBuf, excAddr uint64) bool {
	if !t.step.armed || t.step.fsInt3 == 0 || excAddr != t.step.fsInt3 {
		return false
	}
	next := t.step.fsNext
	t.step = stepState{}
	as.setClass("single step: end of the step veneer")
	as.parkAs(t, ctx, request{kind: reqFault, sig: 5, code: 2, addr: next}, next)
	return true
}
