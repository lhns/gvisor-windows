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
	"log"
	"time"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// Poisoned %fs bases (ADR 0075). An %fs site the patcher left as it is runs with
// the CPU's base; with stubasm.FSPoison there every access faults, so a site whose
// bare operand is mapped, silent with a zero base, is seen.
//
//   - Census (WINSTUB_FSPOISON=1, rewrite mode on FSGSBASE CPUs, CI only): every
//     return poisons; fsFault runs each such instruction with the guest's base.
//   - Sampler (native mode, on unless WINSTUB_FSSAMPLE=0): at most one return per
//     fsSampleGap per address space poisons; the thread's next %fs access outside a
//     veneer faults, and the fault is counted and repaired.

// fsSampleGap is the least time between two samples of an address space: 10 per
// second at most, about 4 ms of debug events per second (a repair's handler takes
// 0.27 to 0.41 ms), the order of Windows' own losses of a busy thread's base.
const fsSampleGap = 100 * time.Millisecond

// fsCPUBase returns the base the stub writes to the CPU on t's return to a guest
// whose base is base.
func (as *addressSpace) fsCPUBase(t *thread, base uint64) uint64 {
	if as.p.fsPoison {
		return stubasm.FSPoison
	}
	t.sampled.Store(false)
	if !as.p.fsSample || base == 0 {
		return base
	}
	now := time.Now().UnixNano()
	last := as.sampleAt.Load()
	if now-last < int64(fsSampleGap) || !as.sampleAt.CompareAndSwap(last, now) {
		return base
	}
	as.nFSSample.Add(1)
	t.sampled.Store(true)
	return stubasm.FSPoison
}

// fsSampleFault handles an access violation of a sampled thread at rip (native
// mode): if it is the poisoned base's (the address fits neither a lost nor the
// right base), the site is counted and the thread's base repaired. It reports
// whether it did.
func (as *addressSpace) fsSampleFault(t *thread, ctx *ctxBuf, rip, addr uint64) bool {
	base := *t.u64(stubasm.PgFS)
	if _, decided := as.fsBaseLost(ctx, rip, addr, base); decided {
		return false
	}
	b, ok := as.readStub(rip, 15)
	if !ok || !hasFSPrefix(b) {
		return false
	}
	if n := insnLen(b); n > 0 {
		b = b[:n]
	}
	t.sampled.Store(false)
	*t.u64(stubasm.PgFSCPU) = base
	as.nFSSampleHit.Add(1)
	as.mu.Lock()
	class := as.fsCodeClass(rip)
	as.mu.Unlock()
	if class != "patched text" && !fsFaultsWithoutBase(b) {
		as.nFSSampleCanary.Add(1)
		as.fsCanary("native sample", rip, class, b)
	}
	if profkeys.On {
		profkeys.Count("winstub %fs sample: "+class+", "+fsForm(b), 0)
	}
	as.setClass("av: %%fs base poisoned by the sampler (native)")
	return as.repairFS(t, ctx, rip, addr, true)
}

// fsCanary logs the first run of an %fs instruction the patcher left whose bare
// operand may be mapped (ADR 0075): with a zero base it would read or write that
// address without a fault.
func (as *addressSpace) fsCanary(by string, rip uint64, class string, b []byte) {
	as.mu.Lock()
	if as.canarySeen == nil {
		as.canarySeen = map[uint64]bool{}
	}
	first := !as.canarySeen[rip]
	as.canarySeen[rip] = true
	as.mu.Unlock()
	if first {
		log.Printf("winstub: FS CANARY (%s): an %%fs instruction at %#x in %s, whose bare operand may be mapped, ran: % x", by, rip, class, b)
	}
}
