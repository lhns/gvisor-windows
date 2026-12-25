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
// the site traps and the debugger runs it with the guest's base (ADR 0075). The census
// is a detector: when Windows drops the base on a context switch, the next run
// before the thread's next return or debug event reads the bad page (the planted loop
// then makes a syscall, which poisons again). Measured: 2 misses in 539520 trapped runs
// (windows-platform 51838015014, 60 runs), so a miss rate above 1 % is a hole.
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
		if res.rounds == 0 || hits == 0 || uint64(res.misses)*100 > hits {
			t.Errorf("census: %d rounds, %d silent misses, %d debugger runs; want rounds, debugger runs and at most 1 %% misses", res.rounds, res.misses, hits)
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

// TestFSTLSForms runs each x86-64 TLS access form from patched text with a lost
// base after every return (native, WINSTUB_FSLOSE=1), with the right base (native)
// and in rewrite mode (ADR 0075). Each must read or write the thread's own value:
// it either faults on its bare operand and is repaired, or was rewritten. The forms:
// local-exec (negative displacement), a TCB field (small positive displacement),
// initial-exec through a GOT slot, TLS descriptors unrelaxed with a dynamic block
// (a positive offset whose bare address is mapped: silent if left native), relaxed
// by the linker to local-exec and to initial-exec (a 2-byte nop between), and the
// 32-bit, 8-bit and store forms of the dynamic case.
func TestFSTLSForms(t *testing.T) {
	if !stubasm.HasFSGSBASE() {
		t.Skip("native mode needs FSGSBASE")
	}
	const (
		fsBase  = 0x5000000
		neg     = 0x80      // static TLS at fsBase-neg
		dyn     = 0x3000000 // dynamic TLS block at fsBase+dyn; the bare address dyn is mapped
		slotAt  = textBase + 0xfe0
		descAt  = textBase + 0xfe8 // {resolver, offset}
		goodNeg = 0x1111222233334444
		goodTCB = 0x5555666677778888
		goodDyn = 0x0123456789ABCDEF
		bad     = 0xBAD0BAD0BAD0BAD0
	)
	rel32 := func(at uint64, n int, to uint64) []byte { return le32(uint32(int64(to) - int64(at+uint64(n)))) }
	type form struct {
		name string
		code func(a *asm) // leaves the value in rdi
		want func(rbx uint64) uint64
		mask uint64
	}
	tlsdesc := func(a *asm) { // lea desc(%rip),%rax; call *(%rax)
		at := a.pc()
		a.emit(append([]byte{0x48, 0x8d, 0x05}, rel32(at, 7, descAt)...)...)
		a.emit(0xff, 0x10)
	}
	got := func(a *asm) { // mov slot(%rip),%rax
		at := a.pc()
		a.emit(append([]byte{0x48, 0x8b, 0x05}, rel32(at, 7, slotAt)...)...)
	}
	toRdi := func(a *asm) { a.emit(0x48, 0x89, 0xc7) } // mov %rax,%rdi
	all := ^uint64(0)
	forms := []form{
		{"local-exec", func(a *asm) { a.emit(0x64, 0x48, 0x8b, 0x04, 0x25, 0x80, 0xff, 0xff, 0xff); toRdi(a) }, func(uint64) uint64 { return goodNeg }, all},
		{"tcb field", func(a *asm) { a.emit(0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0); toRdi(a) }, func(uint64) uint64 { return goodTCB }, all},
		{"initial-exec got", func(a *asm) { got(a); a.emit(0x64, 0x48, 0x8b, 0x00); toRdi(a) }, func(uint64) uint64 { return goodNeg }, all},
		{"tlsdesc dynamic", func(a *asm) { tlsdesc(a); a.emit(0x64, 0x48, 0x8b, 0x00); toRdi(a) }, func(uint64) uint64 { return goodDyn }, all},
		{"tlsdesc relaxed to local-exec", func(a *asm) {
			a.emit(0x48, 0xc7, 0xc0, 0x80, 0xff, 0xff, 0xff, 0x66, 0x90, 0x64, 0x48, 0x8b, 0x00)
			toRdi(a)
		}, func(uint64) uint64 { return goodNeg }, all},
		{"tlsdesc relaxed to initial-exec", func(a *asm) { got(a); a.emit(0x66, 0x90, 0x64, 0x48, 0x8b, 0x00); toRdi(a) }, func(uint64) uint64 { return goodNeg }, all},
		{"tlsdesc dynamic 32-bit", func(a *asm) { tlsdesc(a); a.emit(0x64, 0x8b, 0x00); toRdi(a) }, func(uint64) uint64 { return goodDyn & 0xffffffff }, 0xffffffff},
		{"tlsdesc dynamic 8-bit", func(a *asm) { tlsdesc(a); a.emit(0x64, 0x8a, 0x00); toRdi(a) }, func(uint64) uint64 { return goodDyn & 0xff }, 0xff},
		{"tlsdesc dynamic store", func(a *asm) {
			tlsdesc(a)
			a.emit(0x64, 0x48, 0x89, 0x18) // mov %rbx,%fs:(%rax)
			a.emit(0x49, 0x8b, 0x7d, 0x00) // mov 0(%r13),%rdi
		}, func(rbx uint64) uint64 { return rbx }, all},
	}
	for _, leg := range []struct{ name, mode, lose string }{
		{"native, a lost base at every return", "native", "1"},
		{"native", "native", ""},
		{"rewrite", "rewrite", ""},
	} {
		t.Run(leg.name, func(t *testing.T) {
			t.Setenv("WINSTUB_FSMODE", leg.mode)
			t.Setenv("WINSTUB_FSLOSE", leg.lose)
			fsLoseOn = leg.lose == "1"
			defer func() { fsLoseOn = false }()
			h := newHarness(t)
			for _, f := range forms {
				t.Run(f.name, func(t *testing.T) {
					a := &asm{base: textBase}
					a.emit(bytes.Repeat([]byte{0x90}, 64)...)
					resolver := a.emit(0x48, 0x8b, 0x40, 0x08, 0xc3) // mov 8(%rax),%rax; ret
					a.emit(bytes.Repeat([]byte{0x90}, 16)...)
					top := a.pc()
					f.code(a)
					a.emit(0xb8, 0xf4, 1, 0, 0, 0x0f, 0x05) // mov $500,%eax; syscall
					a.emit(0xeb, byte(int8(int64(top)-int64(a.pc()+2))))
					text := bytes.Repeat([]byte{0xcc}, pageSz)
					copy(text, a.b)
					copy(text[slotAt-textBase:], le64(uint64(-neg&0xffffffffffffffff)))
					copy(text[descAt-textBase:], le64(resolver))
					copy(text[descAt-textBase+8:], le64(dyn))
					mm := h.newMM()
					as := mm.as.(*addressSpace)
					data := []hostarch.AddrRange{{Start: slotAt, End: textBase + pageSz}}
					if err := mapText(as, textBase, h.mf, h.pages(text, 1), rx, false, data, nil, []hostarch.Addr{slotAt}, platform.TextSource{}); err != nil {
						t.Fatalf("MapFileText: %v", err)
					}
					page := func(v uint64) []byte { return bytes.Repeat(le64(v), pageSz/8) }
					h.mapAt(mm, dyn, h.pages(page(bad), 1), rw)
					h.mapAt(mm, fsBase+dyn, h.pages(page(goodDyn), 1), rw)
					tcb := page(goodTCB)
					h.mapAt(mm, fsBase, h.pages(tcb, 1), rw)
					h.mapAt(mm, fsBase-pageSz, h.pages(page(goodNeg), 1), rw)
					h.mapAt(mm, 0xB00000, h.pages(nil, 2), rw) // (the stack of the descriptor call)
					c := h.p.NewContext(pkgcontext.Background())
					defer c.Release()
					ac := newAC(top, 0xB00000+2*pageSz-64)
					r := &ac.StateData().Regs
					r.Fs_base, r.R13 = fsBase, fsBase+dyn
					wrong, repairs0 := 0, as.nFSRepair.Load()
					const n = 200
					for i := 0; i < n; i++ {
						r.Rbx = 0x7700000000000000 + uint64(i)
						rbx := r.Rbx
						_, _, err := c.Switch(pkgcontext.Background(), mm, ac, -1)
						if err != nil || r.Orig_rax != 500 {
							t.Fatalf("switch %d: %v, syscall %d rip %#x", i, err, r.Orig_rax, r.Rip)
						}
						if got, want := r.Rdi&f.mask, f.want(rbx); got != want {
							if wrong++; wrong <= 3 {
								t.Errorf("run %d: read %#x, want %#x", i, got, want)
							}
						}
						r.Rax = 0
					}
					t.Logf("FSTLS %s / %s: %d of %d wrong, %d repairs, odd bases %d", leg.name, f.name, wrong, n, as.nFSRepair.Load()-repairs0, as.nFSOddBase.Load())
				})
			}
		})
	}
}
