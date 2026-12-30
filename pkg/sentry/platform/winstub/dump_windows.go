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
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
	"unsafe"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

var (
	liveMu sync.Mutex
	live   = map[*addressSpace]struct{}{}
)

func registerAS(as *addressSpace) {
	liveMu.Lock()
	live[as] = struct{}{}
	liveMu.Unlock()
}

func unregisterAS(as *addressSpace) {
	liveMu.Lock()
	delete(live, as)
	liveMu.Unlock()
}

// DumpState writes the state of every stub thread of every live address space:
// for diagnosing a hang (a thread waiting for a reply that never comes, or the
// other way round).
func DumpState(w io.Writer) {
	liveMu.Lock()
	defer liveMu.Unlock()
	fmt.Fprintf(w, "winstub: priority demotions %d, restores %d, failures %d\n", demoteStats.demotions.Load(), demoteStats.restores.Load(), demoteStats.failures.Load())
	// First what needs no lock of the address space: a hang may hold one.
	for as := range live {
		fmt.Fprintf(w, "winstub: address space pid %d dead=%v debug events %d, last: %v\n", as.wpid, as.dead.Load(), as.nEvents.Load(), as.lastEvent.Load())
	}
	// CPU cycles each thread used in 300 ms: which threads are running at all.
	cycles := func() map[*thread]uint64 {
		m := map[*thread]uint64{}
		for as := range live {
			as.tmu.Lock()
			for _, t := range as.slots {
				if t != nil && t.started && t.hThread != 0 {
					var c uint64
					pQueryThreadCycle.Call(t.hThread, uintptr(unsafe.Pointer(&c)))
					m[t] = c
				}
			}
			as.tmu.Unlock()
		}
		return m
	}
	c0 := cycles()
	time.Sleep(300 * time.Millisecond)
	c1 := cycles()
	for as := range live {
		fmt.Fprintf(w, "winstub: address space pid %d dead=%v last debug event: %v; TerminateThread fallbacks: %d\n", as.wpid, as.dead.Load(), as.lastEvent.Load(), as.nTermFallback.Load())
		fmt.Fprintf(w, "  counts: debug events %d, %%fs run by the debugger %d, stops moved out of veneers %d, replaced threads %d, %%fs repairs %d (reported as faults %d, reloaded ahead of a fault %d)\n", as.nEvents.Load(), as.nFSInline.Load(), as.nFSFix.Load(), as.nThreadReplaced.Load(), as.nFSRepair.Load(), as.nFSGenuine.Load(), as.nFSPreRepair.Load())
		if as.p.tripwire {
			// (an address space being torn down may have no first thread: the dump of
			// a stall below the commit floor met one and panicked, cleanstorm 51767407263)
			as.tmu.Lock()
			if len(as.slots) > 0 && as.slots[0] != nil && as.slots[0].page != nil {
				fmt.Fprintf(w, "  tripwire: NtSetInformationProcess status %#x\n", uint32(*as.slots[0].u64(stubasm.PgICBStat)))
			}
			as.tmu.Unlock()
		}
		as.dumpFSSites(w)
		as.tmu.Lock()
		for i, t := range as.slots {
			if t == nil || !t.started {
				continue
			}
			t.mu.Lock()
			// Where is the thread? Suspend it for a moment (diagnostics only).
			var rip uint64
			var code uint32
			prevSuspend := int64(-1)
			pGetExitCode.Call(t.hThread, uintptr(unsafe.Pointer(&code)))
			if r, _, _ := pSuspendThread.Call(t.hThread); int32(r) != -1 {
				prevSuspend = int64(r)
				ctx := newCtxBuf()
				if ctx.get(t.hThread, ctxControl, "dump") {
					rip = *ctx.u64(ctxRipOff)
				}
				pResumeThread.Call(t.hThread)
			}
			fmt.Fprintf(w, "  thread %d tid %d: state %d ctlSleep %d stubSleep %d mode %d parked %v lastKind %d req %+v spins %d rip %#x (%s) exit %d suspendcount %d cycles300ms %d replies %d setevents %d (failed %d, error %d) stubwaits %d\n",
				i, t.tid, t.state(), *t.u32(stubasm.PgCtlSlp), *t.u32(stubasm.PgStubSlp), *t.u32(stubasm.PgMode), t.parked, t.lastKind, t.req, *t.u64(stubasm.PgSpins), rip, ntdllSymbol(rip), code, prevSuspend, c1[t]-c0[t], t.nReply.Load(), t.nSet.Load(), t.nSetFail.Load(), t.lastSetErr.Load(), *t.u32(stubasm.PgWaits))
			t.mu.Unlock()
		}
		as.tmu.Unlock()
	}
}

// ntdllSymbol names the ntdll export at or below addr (ntdll is mapped at the
// same address in every process), for reading DumpState.
func ntdllSymbol(addr uint64) string {
	ntd.Load()
	base := ntd.Handle()
	if base == 0 || addr < uint64(base) {
		return "?"
	}
	u32 := func(off uintptr) uint32 { return *(*uint32)(ptr(base + off)) }
	nt := uintptr(u32(0x3C))
	exp := uintptr(u32(nt + 0x18 + 0x70)) // optional header data directory 0
	if exp == 0 {
		return "?"
	}
	n := int(u32(exp + 0x18))
	funcs, names, ords := uintptr(u32(exp+0x1C)), uintptr(u32(exp+0x20)), uintptr(u32(exp+0x24))
	rva := uint32(addr - uint64(base))
	best, bestName := uint32(0), "?"
	for i := 0; i < n; i++ {
		ord := uintptr(*(*uint16)(ptr(base + ords + 2*uintptr(i))))
		f := u32(funcs + 4*ord)
		if f <= rva && f > best {
			p := base + uintptr(u32(names+4*uintptr(i)))
			var b []byte
			for ; *(*byte)(ptr(p)) != 0; p++ {
				b = append(b, *(*byte)(ptr(p)))
			}
			best, bestName = f, string(b)
		}
	}
	return fmt.Sprintf("%s+%#x", bestName, rva-best)
}

// dumpFSSites lists the %fs instructions the debugger ran most often (rewrite mode).
func (as *addressSpace) dumpFSSites(w io.Writer) {
	as.mu.Lock()
	defer as.mu.Unlock()
	type hit struct {
		a uint64
		n uint32
	}
	var hs []hit
	why := map[string]uint32{}
	for a, n := range as.fsHits {
		hs = append(hs, hit{a, n})
		why[as.fsWhy[a]] += n
	}
	sort.Slice(hs, func(i, j int) bool { return hs[i].n > hs[j].n })
	fmt.Fprintf(w, "  veneers: big area %d of %d bytes, pinned slots %+v; %%fs low area used %d of %d bytes, tail pool %d bytes, %d ud2 sites; debugger runs by reason: %v\n",
		as.gcur-stubasm.FSBig, stubasm.FSPin-stubasm.FSBig, as.pins, as.fcur-stubasm.FSVeneers, stubasm.FSVeneersSize, stubasm.VeneersShared-as.ftop, len(as.fsUD2), why)
	fmt.Fprintf(w, "  %%gs: %d sites, %d trampolines, left as they are: %d data-like, %d lazy file text not reached, %d lazy anonymous text; %d in unrewritten executable memory (%d scans, %d us); %d TebGS writes (%d us)\n",
		as.gsSites.Load(), as.gsTramps.Load(), as.gsLeft[gsLeftData].Load(), as.gsLeft[gsLeftWalk].Load(), as.gsLeft[gsLeftAnon].Load(), as.gsExec.Load(), as.gsExecScans.Load(), as.gsExecNS.Load()/1000, as.gsWrites.Load(), as.gsWriteNS.Load()/1000)
	for i := 0; i < len(hs) && i < 8; i++ {
		fmt.Fprintf(w, "  hot %%fs site %#x: %d runs, %s, bytes % x\n", hs[i].a, hs[i].n, as.fsWhy[hs[i].a], as.fsUD2[hs[i].a])
	}
}
