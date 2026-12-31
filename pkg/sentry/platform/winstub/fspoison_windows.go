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
	"log"
	"os"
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

// fsLoseOn (WINSTUB_FSLOSE=1, tests only): native returns give the CPU a zero base,
// a lost base at every return, so every %fs site's lost-base path runs.
var fsLoseOn = os.Getenv("WINSTUB_FSLOSE") == "1"

// fsCPUBase returns the base the stub writes to the CPU on t's return to a guest
// whose base is base.
func (as *addressSpace) fsCPUBase(t *thread, base uint64) uint64 {
	if as.p.fsPoison {
		return stubasm.FSPoison
	}
	t.sampled.Store(false)
	if fsLoseOn && !as.p.fsRewrite {
		return 0 // (tests: a lost base at every return; the repair routine reloads PgFS)
	}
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
	if !ok || !hasFSOnlyPrefix(b) {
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
	bare, ok := fsBare(ctx, b)
	mapped := !ok || as.fsBareMapped(bare)
	if mapped {
		as.nFSSampleCanary.Add(1)
		as.fsCanary("native sample", rip, class, b, bare, ok)
	}
	if profkeys.On {
		profkeys.Count(fmt.Sprintf("winstub %%fs sample: %s, %s, bare operand mapped: %v", class, fsForm(b), mapped), 0)
	}
	as.setClass("av: %%fs base poisoned by the sampler (native)")
	return as.repairFS(t, ctx, rip, addr, true)
}

// fsCensus checks an unrewritten %fs instruction the census trapped (rewrite
// mode, ADR 0075): its bare operand, the address a zero base gives, must not be
// mapped, or the instruction runs silently wrong whenever the base is 0.
func (as *addressSpace) fsCensus(ctx *ctxBuf, rip uint64, b []byte) {
	bare, ok := fsBare(ctx, b)
	mapped := !ok || as.fsBareMapped(bare)
	if profkeys.On {
		profkeys.Count(fmt.Sprintf("winstub %%fs census: %s, bare operand mapped: %v", fsForm(b), mapped), 0)
	}
	if mapped {
		as.mu.Lock()
		class := as.fsCodeClass(rip)
		as.mu.Unlock()
		as.fsCanary("census", rip, class, b, bare, ok)
	}
}

// fsBare returns the bare operand of the %fs access b with the registers of ctx:
// the address of the access with a zero base. ok is false if b cannot be decoded.
func fsBare(ctx *ctxBuf, b []byte) (uint64, bool) {
	r, ok := parseFS(b)
	if !ok {
		return 0, false
	}
	x := uint64(int64(r.disp))
	if r.base >= 0 {
		x += *ctx.u64(ctxRegsOff + uintptr(8*r.base))
	}
	if r.index >= 0 {
		x += *ctx.u64(ctxRegsOff + uintptr(8*r.index)) << r.scale
	}
	if r.addr32 {
		x = uint64(uint32(x))
	}
	return x, true
}

// fsBareMapped reports whether a is committed memory of the stub process (guest,
// stub or Windows): an access there does not fault.
func (as *addressSpace) fsBareMapped(a uint64) bool {
	if a < 0x10000 || a >= 0x8000_0000_0000 {
		return false
	}
	return len(queryCommitted(as.h, a, a+1)) > 0
}

// fsOddBase counts an %fs fault whose address fits neither a zero base nor the
// guest's (ADR 0075's premise: Windows only ever drops the base to 0); the first
// ones are logged with the base the CPU had.
func (as *addressSpace) fsOddBase(ctx *ctxBuf, rip, addr, base uint64) {
	if addr == ^uint64(0) {
		return // (a non-canonical address: #GP reports no address)
	}
	b, ok := as.readStub(rip, 15)
	if !ok || !hasFSOnlyPrefix(b) {
		return
	}
	x, ok := fsBare(ctx, b)
	if !ok || addr == x || addr == x+base {
		return
	}
	if n := as.nFSOddBase.Add(1); n <= 5 {
		log.Printf("winstub: %%fs fault at %#x with a base that is neither 0 nor the guest's: %#x (guest %#x)", rip, addr-x, base)
	}
}

// fsCanary logs the first run of an %fs instruction whose bare operand is mapped
// or cannot be decoded (ADR 0075): with a zero base it would read or write that
// address without a fault.
func (as *addressSpace) fsCanary(by string, rip uint64, class string, b []byte, bare uint64, decoded bool) {
	as.mu.Lock()
	if as.canarySeen == nil {
		as.canarySeen = map[uint64]bool{}
	}
	first := !as.canarySeen[rip]
	as.canarySeen[rip] = true
	as.mu.Unlock()
	if first {
		what := fmt.Sprintf("whose bare operand %#x is mapped", bare)
		if !decoded {
			what = "whose operand cannot be decoded"
		}
		log.Printf("winstub: FS CANARY (%s): an %%fs instruction at %#x in %s, %s, ran: % x", by, rip, class, what, b)
	}
}
