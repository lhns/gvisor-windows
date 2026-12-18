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
	"slices"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// Execute breakpoints for unreached syscalls in lazy file text. The flow walker
// (walk.go) leaves a `0f 05` pair of a patched page as it is when no direct flow
// reaches it, since in a packer's stub page it is most often compressed data. Real
// code that only an indirect jump reaches (UPX's error path) would run the syscall
// on Windows. The most plausible candidates (up to four, the debug registers) get a
// hardware execute breakpoint in every thread of the address space; the debug
// event parks the thread as a syscall, as the ud2 of a patched site does.
// Windows keeps Dr0-Dr3 and Dr7 per thread across context switches; the platform
// otherwise does not use them.

// drSet holds the addresses of the breakpoints (Dr0..Dr3); 0 is a free register.
type drSet [4]uint64

const (
	ctxDebugRegs = 0x00100010 // CONTEXT_AMD64 | CONTEXT_DEBUG_REGISTERS
	ctxDr0Off    = 0x48
	ctxDr6Off    = 0x68
	ctxDr7Off    = 0x70
	eflagsRF     = 0x10000 // resume flag: run the instruction a breakpoint is on
)

// setBreakpoints makes want the breakpoints of the address space; the threads learn
// of it at their next event or reply (drApply, drSyncParked). It reports whether
// the caller should log an overflow (once per address space).
func (as *addressSpace) setBreakpoints(want drSet, overflow bool) (logNow bool) {
	as.drMu.Lock()
	defer as.drMu.Unlock()
	if want != as.drWant {
		as.drWant, as.drDirty = want, true
	}
	if overflow && !as.drLogged {
		as.drLogged = true
		return true
	}
	return false
}

// clearBreakpoints forgets the breakpoints (the stub is emptied for a new owner);
// threads that still have them are corrected when they are next answered.
func (as *addressSpace) clearBreakpoints() {
	as.drMu.Lock()
	as.drWant, as.drDirty, as.drLogged = drSet{}, false, false
	as.drMu.Unlock()
}

func (as *addressSpace) breakpoints() drSet {
	as.drMu.Lock()
	defer as.drMu.Unlock()
	return as.drWant
}

// writeBreakpoints programs the debug registers of the thread h: the breakpoints as
// execute breakpoints (RW and LEN zero) with local enable bits. The thread must be
// stopped (at a debug event, suspended, or not started).
func writeBreakpoints(h uintptr, want drSet) bool {
	c := newCtxBuf()
	if !c.get(h, ctxDebugRegs, "debug registers") {
		return false
	}
	var dr7 uint64
	for i, a := range want {
		*c.u64(uintptr(ctxDr0Off + 8*i)) = a
		if a != 0 {
			dr7 |= 1 << (2 * i)
		}
	}
	*c.u64(ctxDr6Off) = 0
	*c.u64(ctxDr7Off) = dr7
	return c.set(h, "debug registers")
}

// drApply tells the thread t, stopped at a debug event, of the current breakpoints,
// and, if they changed, every other thread that runs guest code (the others get
// them when they are answered: drSyncParked).
func (as *addressSpace) drApply(t *thread) {
	as.drMu.Lock()
	want, dirty := as.drWant, as.drDirty
	as.drDirty = false
	as.drMu.Unlock()
	if t.drHave != want && writeBreakpoints(t.hThread, want) {
		t.drHave = want
	}
	if !dirty {
		return
	}
	as.tmu.Lock()
	var others []*thread
	for _, o := range as.byTid {
		if o != t && o.idx != 0 && o.started {
			others = append(others, o)
		}
	}
	as.tmu.Unlock()
	for _, o := range others {
		// Only a thread that runs guest code now (as interrupt chooses): the others
		// are suspended in the stub or the kernel, and are corrected when answered.
		if o.drHave == want || o.state() != 0 || atomic.LoadUint32(o.u32(stubasm.PgRunning)) == 0 || atomic.LoadUint32(o.u32(stubasm.PgStubSlp)) != 0 {
			continue
		}
		as.drSyncStopped(o, want)
	}
}

// drSyncParked brings a thread that waits for its reply up to date, before it is
// answered (resume).
func (as *addressSpace) drSyncParked(t *thread) {
	if !t.started || t.hThread == 0 {
		return
	}
	want := as.breakpoints()
	if t.drHave != want {
		as.drSyncStopped(t, want)
	}
}

// drSyncStopped suspends t for the time of writing its debug registers.
func (as *addressSpace) drSyncStopped(t *thread, want drSet) {
	t.stopMu.Lock()
	defer t.stopMu.Unlock()
	if t.hThread == 0 || t.drHave == want {
		return
	}
	if r, _, _ := pSuspendThread.Call(t.hThread); int32(r) == -1 {
		return
	}
	ok := writeBreakpoints(t.hThread, want)
	pResumeThread.Call(t.hThread)
	if ok {
		t.drHave = want
	}
}

// drHit handles a single-step exception at rip: an execute breakpoint of the thread
// is one. A breakpoint on an unreached syscall (`0f 05` still in the text) is the
// syscall: the thread is parked as for a ud2 site, and a restart of it fires the
// breakpoint again. One that is not (a stale one left in the thread by an earlier
// owner of the stub, or on text that was patched since) is switched off and the
// instruction runs. It reports false if the exception is not one of ours (a single
// step the guest asked for).
func (as *addressSpace) drHit(t *thread, ctx *ctxBuf, rip uint64) bool {
	want := as.breakpoints()
	if !slices.Contains(want[:], rip) && !slices.Contains(t.drHave[:], rip) {
		return false
	}
	if slices.Contains(want[:], rip) {
		if b, ok := as.readStub(rip, 2); ok && b[0] == 0x0F && b[1] == 0x05 {
			as.setClass("breakpoint: unreached syscall in lazy file text")
			as.parkAs(t, ctx, request{kind: reqSyscall}, rip+2)
			return true
		}
	}
	as.setClass("breakpoint: stale")
	debugf("stale execute breakpoint at %#x (thread %d)", rip, t.idx)
	if writeBreakpoints(t.hThread, want) {
		t.drHave = want
	}
	*(*uint32)(ptr(ctx.base() + ctxEFlagsOff)) |= eflagsRF
	ctx.set(t.hThread, "dr hit")
	return true
}
