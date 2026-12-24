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
	"bytes"
	"testing"
	"time"

	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// fsPlanted is an unrewritten %fs site whose bare operand is mapped (ADR 0075):
// patched text calls `mov %fs:(%rdx),%rax; ret` in writable and executable
// memory, which the patcher never rewrites. The bare operand (rdx) is a page of
// bad values, the base plus rdx a page of good ones. The text loop makes a
// syscall 500 after reads rounds, 501 with rdi = the value on a wrong read.
type fsPlanted struct {
	rounds, misses int
	as             *addressSpace
}

func runFSPlanted(t *testing.T, h *harness, dur time.Duration, reads int) fsPlanted {
	const (
		jitAt   = 0x900000
		stackAt = 0xB00000
		bareAt  = 0x3000000
		fsBase  = 0x5000000
		good    = 0x600D600D600D600D
		bad     = 0xBAD0BAD0BAD0BAD0
	)
	rel8 := func(at, to uint64) byte { return byte(int8(int64(to) - int64(at+2))) }
	a := &asm{base: textBase}
	a.emit(bytes.Repeat([]byte{0x90}, 64)...)
	top := a.emit(0xb9)
	a.emit(le32(uint32(reads))...)          // mov $reads,%ecx
	inner := a.emit(0xff, 0xd6)             // call *%rsi
	a.emit(0x48, 0x39, 0xd8)                // cmp %rbx,%rax
	jne := a.emit(0x75, 0)                  // jne miss
	a.emit(0xff, 0xc9)                      // dec %ecx
	a.emit(0x75, rel8(a.pc(), inner))       // jnz inner
	a.emit(0xb8, 0xf4, 1, 0, 0, 0x0f, 0x05) // mov $500,%eax; syscall
	a.emit(0xeb, rel8(a.pc(), top))         // jmp top
	miss := a.emit(0x48, 0x89, 0xc7)        // mov %rax,%rdi
	a.emit(0xb8, 0xf5, 1, 0, 0, 0x0f, 0x05) // mov $501,%eax; syscall
	a.emit(0xeb, rel8(a.pc(), top))         // jmp top
	a.b[jne-textBase+1] = rel8(jne, miss)

	mm := h.newMM()
	as := mm.as.(*addressSpace)
	text := bytes.Repeat([]byte{0xcc}, pageSz)
	copy(text, a.b)
	if err := mapText(as, textBase, h.mf, h.pages(text, 1), rx, false, nil, nil, nil, platform.TextSource{}); err != nil {
		t.Fatalf("MapFileText: %v", err)
	}
	jit := append([]byte{0x64, 0x48, 0x8b, 0x02, 0xc3}, bytes.Repeat([]byte{0xcc}, pageSz-5)...) // mov %fs:(%rdx),%rax; ret
	h.mapAt(mm, jitAt, h.pages(jit, 1), hostarch.AnyAccess)
	h.mapAt(mm, stackAt, h.pages(nil, 4), rw)
	h.mapAt(mm, bareAt, h.pages(bytes.Repeat(le64(bad), pageSz/8), 1), rw)
	h.mapAt(mm, bareAt+fsBase, h.pages(bytes.Repeat(le64(good), pageSz/8), 1), rw)

	c := h.p.NewContext(pkgcontext.Background())
	defer c.Release()
	ac := newAC(top, stackAt+4*pageSz-64)
	r := &ac.StateData().Regs
	r.Fs_base, r.Rdx, r.Rbx, r.Rsi = fsBase, bareAt, good, jitAt
	res := fsPlanted{as: as}
	for t0 := time.Now(); time.Since(t0) < dur; {
		_, _, err := c.Switch(pkgcontext.Background(), mm, ac, -1)
		switch {
		case err == nil && r.Orig_rax == 500:
			res.rounds++
		case err == nil && r.Orig_rax == 501 && r.Rdi == bad:
			res.misses++
		default:
			t.Fatalf("switch: %v, syscall %d rdi %#x rip %#x", err, r.Orig_rax, r.Rdi, r.Rip)
		}
		r.Rax = 0
	}
	return res
}

// TestFSPoisonCensus: in rewrite mode the planted site reads the bad page on every
// run (the blind spot); with WINSTUB_FSPOISON=1 the CPU base is in the kernel half,
// the site traps and the debugger runs it with the guest's base (ADR 0075).
func TestFSPoisonCensus(t *testing.T) {
	if !stubasm.HasFSGSBASE() {
		t.Skip("the census switch needs FSGSBASE")
	}
	t.Setenv("WINSTUB_FSMODE", "rewrite")
	t.Run("without the switch", func(t *testing.T) {
		h := newHarness(t)
		res := runFSPlanted(t, h, 500*time.Millisecond, 64)
		t.Logf("FSPOISON off: %d rounds, %d silent misses", res.rounds, res.misses)
		if res.misses == 0 {
			t.Errorf("the planted site read the right value %d rounds without the switch: the test no longer shows the blind spot", res.rounds)
		}
	})
	t.Run("with the switch", func(t *testing.T) {
		t.Setenv("WINSTUB_FSPOISON", "1")
		h := newHarness(t)
		res := runFSPlanted(t, h, time.Second, 64)
		hits := res.as.nFSInline.Load()
		t.Logf("FSPOISON on: %d rounds, %d silent misses, %d debugger runs", res.rounds, res.misses, hits)
		if res.misses != 0 || res.rounds == 0 || hits == 0 {
			t.Errorf("census: %d rounds, %d silent misses, %d debugger runs; want rounds, no miss, debugger runs", res.rounds, res.misses, hits)
		}
	})
}

// TestFSSampledPoison: in native mode the sampler poisons one return per 100 ms at
// most; the sampled thread's next %fs access, the planted site, faults and is
// counted as a canary hit (ADR 0075).
func TestFSSampledPoison(t *testing.T) {
	if !stubasm.HasFSGSBASE() {
		t.Skip("native mode needs FSGSBASE")
	}
	t.Setenv("WINSTUB_FSMODE", "native")
	h := newHarness(t)
	const dur = 2 * time.Second
	res := runFSPlanted(t, h, dur, 4)
	samples, hits, canary := res.as.nFSSample.Load(), res.as.nFSSampleHit.Load(), res.as.nFSSampleCanary.Load()
	t.Logf("FSSAMPLE: %d rounds, %d silent misses (lost bases), %d samples, %d sampled faults, %d canary hits", res.rounds, res.misses, samples, hits, canary)
	if canary < 3 {
		t.Errorf("%d canary hits at the planted site in %v, want at least 3", canary, dur)
	}
	if max := uint64(dur/(100*time.Millisecond)) + 2; samples > max {
		t.Errorf("%d samples in %v, want at most %d (10 per second)", samples, dur, max)
	}
}
