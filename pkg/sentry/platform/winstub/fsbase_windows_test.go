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
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// fsSiteRewritten reports whether p rewrites the %fs instruction b into a veneer:
// every one in rewrite mode, in native mode those a lost base would not fault on
// (ADR 0058).
func fsSiteRewritten(p *Platform, b []byte) bool {
	return p.fsVeneers && (p.fsRewrite || !fsFaultsWithoutBase(b))
}

// TestFSBaseLostSilent counts %fs accesses that went to the wrong address without
// a fault. Guest threads read %fs:(%rdx), %fs:0x3000000 %fs:0x28 or the relaxed initial-exec
// form in a loop (four variants); the bare operand (without the base) is a mapped canary page, except
// at 0x28, and each thread's own base leads to a value of its own, so a thread whose base Windows dropped reads the canary, one that runs
// with another thread's base reads that thread's value, and either is reported.
// Phases: threads alone, more threads than CPUs (descheduling), with a thread
// making debug events (in native mode also without preRepairOthers, which only
// shows the mechanism), and with interrupts.
func TestFSBaseLostSilent(t *testing.T) {
	h := newHarness(t)
	const (
		canaryAt = 0x3000000 // the bare operand
		fsBase0  = 0x5000000 // thread i: base fsBase0+i*pageSz, so its value lies at canaryAt+fsBase0+i*pageSz
		good     = 0x600D600D600D600D
		bad      = 0xBAD0BAD0BAD0BAD0
		iters    = 1 << 18 // %fs reads between two progress syscalls
		dur      = 5 * time.Second
	)
	const gotSlot = textBase + 0xff8 // the last qword of the text page
	a := &asm{base: textBase}
	a.emit(bytes.Repeat([]byte{0x90}, 64)...) // (the sites in the first bytes of a text range are handled by the debugger)
	rel8 := func(at, to uint64) byte { return byte(int8(int64(to) - int64(at+2))) }
	// Five loops, thread i runs variant i%5: the same read with a register-based
	// operand (the bare operand is the canary), with a large displacement (rewritten
	// since ADR 0058; the bare operand is the canary too), with a small one and in the
	// relaxed initial-exec form and through a TLS GOT slot (these stay native: a lost
	// base faults and is repaired).
	var tops []uint64
	for _, rd := range [][]byte{
		{0x64, 0x48, 0x8b, 0x02},                      // mov %fs:(%rdx),%rax
		{0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0x03}, // mov %fs:0x3000000,%rax
		{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0}, // mov %fs:0x28,%rax
		// mov $0x30,%rax; mov %fs:(%rax),%rax: relaxed initial-exec TLS, stays native
		// (fsRelaxedFaults: a lost base faults at 0x30 and is repaired)
		{0x48, 0xc7, 0xc0, 0x30, 0, 0, 0, 0x64, 0x48, 0x8b, 0x00},
		// mov slot(%rip),%rax; mov %fs:(%rax),%rax: initial-exec TLS through a GOT slot
		// the text mapping names as a TLS slot (fsGotFaults; the slot holds 0x38 here, so
		// a lost base faults at 0x38 and is repaired)
		nil,
	} {
		if rd == nil {
			rd = append([]byte{0x48, 0x8b, 0x05}, le32(uint32(gotSlot-(a.pc()+5+7)))...) // (it follows the 5-byte mov $iters,%ecx)
			rd = append(rd, 0x64, 0x48, 0x8b, 0x00)
		}
		top := a.emit(0xb9)
		tops = append(tops, top)
		a.emit(le32(iters)...) // mov $iters,%ecx
		inner := a.emit(rd...)
		a.emit(0x48, 0x39, 0xd8)                // cmp %rbx,%rax
		jne := a.emit(0x75, 0)                  // jne miss
		a.emit(0xff, 0xc9)                      // dec %ecx
		a.emit(0x75, rel8(a.pc(), inner))       // jnz inner
		a.emit(0xb8, 0xf4, 1, 0, 0, 0x0f, 0x05) // mov $500,%eax; syscall: progress
		a.emit(0xeb, rel8(a.pc(), top))         // jmp top
		miss := a.emit(0x48, 0x89, 0xc7)        // mov %rax,%rdi
		a.emit(0xb8, 0xf5, 1, 0, 0, 0x0f, 0x05) // mov $501,%eax; syscall: a silent miss
		a.emit(0xeb, rel8(a.pc(), top))         // jmp top
		a.b[jne-textBase+1] = rel8(jne, miss)
	}
	evSite := a.emit(0x0f, 0x0b) // ud2: one debug event per run
	a.emit(0xeb, rel8(a.pc(), evSite))

	type counts struct{ rounds, misses, foreign, intrs, events int64 }
	run := func(t *testing.T, threads int, events, intr, preRepair bool) counts {
		mm := h.newMM()
		text := append(bytes.Repeat([]byte{0xcc}, pageSz-8), le64(0x38)...)
		copy(text, a.b)
		if err := mm.as.(*addressSpace).MapFileText(textBase, h.mf, h.pages(text, 1), rx, false, nil, nil, []hostarch.Addr{gotSlot}, platform.TextSource{}); err != nil {
			t.Fatalf("MapFileText: %v", err)
		}
		h.mapAt(mm, canaryAt, h.pages(bytes.Repeat(le64(bad), pageSz/8), 1), rw)
		var own []byte
		for i := 0; i < threads; i++ {
			own = append(own, bytes.Repeat(le64(good+uint64(i)), pageSz/8)...)
		}
		h.mapAt(mm, canaryAt+fsBase0, h.pages(own, threads), rw)
		h.mapAt(mm, fsBase0, h.pages(own, threads), rw) // (the value at base+0x28)
		as := mm.as.(*addressSpace)
		old := h.p.preRepair
		h.p.preRepair = preRepair && !h.p.fsRewrite
		defer func() { h.p.preRepair = old }()
		ev0, rep0, pre0 := as.nEvents.Load(), as.nFSRepair.Load(), as.nFSPreRepair.Load()
		var c counts
		var stop atomic.Bool
		var wg sync.WaitGroup
		errs := make(chan error, threads+1)
		ctxs := make([]platform.Context, threads)
		for i := range ctxs {
			ctxs[i] = h.p.NewContext(pkgcontext.Background())
		}
		for i := 0; i < threads; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				ac := newAC(tops[i%len(tops)], 0)
				r := &ac.StateData().Regs
				r.Fs_base, r.Rdx, r.Rbx = fsBase0+uint64(i)*pageSz, canaryAt, good+uint64(i)
				for !stop.Load() {
					_, _, err := ctxs[i].Switch(pkgcontext.Background(), mm, ac, -1)
					switch {
					case err == nil && r.Orig_rax == 500:
						atomic.AddInt64(&c.rounds, 1)
						r.Rax = 0
					case err == nil && r.Orig_rax == 501 && r.Rdi == bad:
						atomic.AddInt64(&c.misses, 1)
						r.Rax = 0
					case err == nil && r.Orig_rax == 501 && r.Rdi-good < uint64(threads):
						atomic.AddInt64(&c.foreign, 1)
						r.Rax = 0
					case err == platform.ErrContextInterrupt:
						atomic.AddInt64(&c.intrs, 1)
					default:
						errs <- fmt.Errorf("thread %d: %v, syscall %d rdi %#x rip %#x", i, err, r.Orig_rax, r.Rdi, r.Rip)
						return
					}
				}
			}(i)
		}
		if events {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ec := h.p.NewContext(pkgcontext.Background())
				defer ec.Release()
				ac := newAC(evSite, 0)
				for !stop.Load() {
					si, _, err := ec.Switch(pkgcontext.Background(), mm, ac, -1)
					if err != platform.ErrContextSignal || si.Signo != 4 {
						errs <- fmt.Errorf("event thread: %v %+v", err, si)
						return
					}
					c.events++
				}
			}()
		}
		if intr {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for n := 0; !stop.Load(); n++ {
					ctxs[n%threads].Interrupt()
					for t0 := time.Now(); time.Since(t0) < 50*time.Microsecond; {
					}
				}
			}()
		}
		time.Sleep(dur)
		stop.Store(true)
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(switchMax):
			t.Fatal("threads did not stop")
		}
		for _, ctx := range ctxs {
			ctx.Release()
		}
		close(errs)
		for err := range errs {
			t.Error(err)
		}
		t.Logf("FSSILENT %s: %d threads on %d CPUs, %d progress rounds (%d reads), %d silent misses at the bare operand, %d with another thread's base, %d interrupts, %d ud2 events; debug events %d, repairs %d, reloaded ahead %d",
			t.Name(), threads, runtime.NumCPU(), c.rounds, c.rounds*iters, c.misses, c.foreign, c.intrs, c.events,
			as.nEvents.Load()-ev0, as.nFSRepair.Load()-rep0, as.nFSPreRepair.Load()-pre0)
		return c
	}
	n := runtime.NumCPU()
	var total int64
	for _, ph := range []struct {
		name                    string
		threads                 int
		events, intr, preRepair bool
	}{
		{"alone", n, false, false, true},
		{"oversubscribed", 4 * n, false, false, true},
		{"events", n, true, false, true},
		{"events without pre-repair", n, true, false, false},
		{"interrupts", n, false, true, true},
	} {
		if !ph.preRepair && h.p.fsRewrite {
			continue // (the same as "events")
		}
		t.Run(ph.name, func(t *testing.T) {
			if c := run(t, ph.threads, ph.events, ph.intr, ph.preRepair); ph.preRepair {
				total += c.misses + c.foreign
			}
		})
	}
	if total > 0 {
		t.Errorf("%d %%fs reads went to the wrong address without a fault (FSSILENT lines)", total)
	}
}

// TestFSPaddingTrampoline: an %fs load whose neighbours are branch targets has no
// window; the 10-byte padding before it (after a jmp) holds the jump to its veneer
// and the load becomes a short jump back (planFSPadding). A branch to the load and a
// branch to the padding both read the thread's own value (ADR 0058).
func TestFSPaddingTrampoline(t *testing.T) {
	h := newHarness(t)
	mm := h.newMM()
	a := &asm{base: textBase}
	a.emit(bytes.Repeat([]byte{0x90}, 64)...) // (the sites in the first bytes of a text range are handled by the debugger)
	rel8 := func(at, to uint64) byte { return byte(int8(int64(to) - int64(at+2))) }
	toSite := a.emit(0xeb, 0)                                  // jmp site
	toPad := a.emit(0xeb, 0)                                   // jmp pad (and nothing falls into the padding)
	pad := a.emit(0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0) // nopw %cs:0(%rax,%rax,1)
	site := a.emit(0x64, 0x48, 0x8b, 0x02)                     // mov %fs:(%rdx),%rax
	next := a.emit(0x48, 0x89, 0xc7)                           // mov %rax,%rdi: a branch target
	a.emit(0xb8, 0xf4, 1, 0, 0, 0x0f, 0x05)                    // mov $500,%eax; syscall
	a.emit(0xeb, rel8(a.pc(), next))                           // jmp next
	a.b[toSite-textBase+1], a.b[toPad-textBase+1] = rel8(toSite, site), rel8(toPad, pad)
	h.mapAt(mm, textBase, h.pages(a.b, 1), rx)
	h.mapAt(mm, tlsBase, h.pages(tlsData(), 1), rw)
	as := mm.as.(*addressSpace)
	if b, ok := as.readStub(site, 2); !ok || b[0] != 0xEB || uint64(int64(site)+2+int64(int8(b[1]))) != pad {
		t.Fatalf("the load at %#x is % x, want a jmp to the padding at %#x", site, b, pad)
	}
	as.mu.Lock()
	ud := as.fsUD2[site] != nil
	as.mu.Unlock()
	if ud {
		t.Fatalf("the load went to the debugger")
	}
	for _, start := range []uint64{toSite, toPad} {
		c := h.p.NewContext(pkgcontext.Background())
		ac := newAC(start, 0)
		r := &ac.StateData().Regs
		r.Fs_base, r.Rdx = tlsBase, 8
		if nr := h.syscall(c, mm, ac); nr != 500 || r.Rdi != 0x2222 {
			t.Errorf("from %#x: syscall %d rdi %#x, want 500 and the TLS word at 8 (0x2222)", start, nr, r.Rdi)
		}
		c.Release()
	}
}

// TestFSNearPadTrampoline: an %fs load with no window and no padding right before
// it uses a run of padding further away (planFSNearPad): the run starts with a jmp
// over it, then the jump to the veneer, and the load becomes a jmp to that jump. A
// branch to the load reads the thread's own value; code that falls into the padding
// goes on after it as before (ADR 0058).
func TestFSNearPadTrampoline(t *testing.T) {
	h := newHarness(t)
	mm := h.newMM()
	a := &asm{base: textBase}
	a.emit(bytes.Repeat([]byte{0x90}, 64)...) // (the sites in the first bytes of a text range are handled by the debugger)
	rel8 := func(at, to uint64) byte { return byte(int8(int64(to) - int64(at+2))) }
	toSite := a.emit(0xeb, 0)                                  // jmp site
	live := a.emit(0x31, 0xdb)                                 // xor %ebx,%ebx (falls into the padding)
	pad := a.emit(0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0) // nopw %cs:0(%rax,%rax,1)
	a.emit(0xb3, 0x07)                                         // mov $7,%bl
	a.emit(0x48, 0x89, 0xdf)                                   // mov %rbx,%rdi
	a.emit(0xb8, 0xf5, 1, 0, 0, 0x0f, 0x05)                    // mov $501,%eax; syscall
	self := a.emit(0xeb, 0xfe)                                 // jmp .
	site := a.emit(0x64, 0x48, 0x8b, 0x02)                     // mov %fs:(%rdx),%rax
	next := a.emit(0x48, 0x89, 0xc7)                           // mov %rax,%rdi: a branch target
	a.emit(0xb8, 0xf4, 1, 0, 0, 0x0f, 0x05)                    // mov $500,%eax; syscall
	a.emit(0xeb, rel8(a.pc(), next))                           // jmp next
	a.b[toSite-textBase+1] = rel8(toSite, site)
	_ = self
	h.mapAt(mm, textBase, h.pages(a.b, 1), rx)
	h.mapAt(mm, tlsBase, h.pages(tlsData(), 1), rw)
	as := mm.as.(*addressSpace)
	b, ok := as.readStub(site, 2)
	p, okp := as.readStub(pad, 2)
	if !ok || !okp || b[0] != 0xEB || uint64(int64(site)+2+int64(int8(b[1]))) != pad+2 || p[0] != 0xEB || p[1] != 8 {
		t.Fatalf("the load at %#x is % x and the padding at %#x % x: want a jmp to the padding's jump and a jmp over the padding", site, b, pad, p)
	}
	for _, c := range []struct {
		start, nr, rdi uint64
	}{{toSite, 500, 0x2222}, {live, 501, 7}} {
		ctx := h.p.NewContext(pkgcontext.Background())
		ac := newAC(c.start, 0)
		r := &ac.StateData().Regs
		r.Fs_base, r.Rdx, r.Rbx = tlsBase, 8, 0x1100
		if nr := h.syscall(ctx, mm, ac); nr != c.nr || r.Rdi != c.rdi {
			t.Errorf("from %#x: syscall %d rdi %#x, want %d and %#x", c.start, nr, r.Rdi, c.nr, c.rdi)
		}
		ctx.Release()
	}
}

// TestFSRelayTrampoline: an %fs load with no window, no padding before it and no run
// long enough within a short jump reaches its veneer through a hop (planFSRelay): a
// 6-byte run nearby becomes `jmp +2; jmp rel8` to the jump in a 10-byte run further
// away. A branch to the load reads the thread's own value; code that falls into
// either run goes on after it as before (ADR 0058).
func TestFSRelayTrampoline(t *testing.T) {
	h := newHarness(t)
	mm := h.newMM()
	a := &asm{base: textBase}
	fill := func(to uint64) {
		for a.pc() < to {
			a.emit(0xcc)
		}
	}
	rel8 := func(at, to uint64) byte { return byte(int8(int64(to) - int64(at+2))) }
	fill(textBase + 64)                                       // (the sites in the first bytes of a text range are handled by the debugger)
	toSite := a.emit(0xe9, 0, 0, 0, 0)                        // jmp site
	live2 := a.emit(0x31, 0xdb)                               // xor %ebx,%ebx (falls into the long run)
	r2 := a.emit(0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0) // 10-byte nop
	a.emit(0xb3, 0x09, 0x48, 0x89, 0xdf)                      // mov $9,%bl; mov %rbx,%rdi
	a.emit(0xb8, 0xf6, 1, 0, 0, 0x0f, 0x05, 0xeb, 0xfe)       // mov $502,%eax; syscall; jmp .
	site := r2 + 142                                          // out of a short jump's reach from the site, in reach of the hop
	r1 := site - 26
	fill(r1 - 2)
	live1 := a.emit(0x31, 0xdb)                         // xor %ebx,%ebx (falls into the short run)
	a.emit(0x66, 0x0f, 0x1f, 0x44, 0, 0)                // 6-byte nop at r1
	a.emit(0xb3, 0x07, 0x48, 0x89, 0xdf)                // mov $7,%bl; mov %rbx,%rdi
	a.emit(0xb8, 0xf5, 1, 0, 0, 0x0f, 0x05, 0xeb, 0xfe) // mov $501,%eax; syscall; jmp .
	fill(site)
	a.emit(0x64, 0x48, 0x8b, 0x02)          // mov %fs:(%rdx),%rax
	next := a.emit(0x48, 0x89, 0xc7)        // mov %rax,%rdi: a branch target
	a.emit(0xb8, 0xf4, 1, 0, 0, 0x0f, 0x05) // mov $500,%eax; syscall
	a.emit(0xeb, rel8(a.pc(), next))        // jmp next
	copy(a.b[toSite-textBase+1:], le32(uint32(site-(toSite+5))))
	h.mapAt(mm, textBase, h.pages(a.b, 1), rx)
	h.mapAt(mm, tlsBase, h.pages(tlsData(), 1), rw)
	as := mm.as.(*addressSpace)
	b, _ := as.readStub(site, 2)
	p1, _ := as.readStub(r1, 4)
	if len(b) < 2 || len(p1) < 4 || b[0] != 0xEB || uint64(int64(site)+2+int64(int8(b[1]))) != r1+2 || p1[0] != 0xEB || p1[1] != 4 || p1[2] != 0xEB || uint64(int64(r1)+4+int64(int8(p1[3]))) != r2+2 {
		t.Fatalf("the load %#x is % x, the short run %#x % x: want a jmp to the hop and a hop to the long run's jump at %#x", site, b, r1, p1, r2+2)
	}
	for _, c := range []struct{ start, nr, rdi uint64 }{{toSite, 500, 0x2222}, {live1, 501, 7}, {live2, 502, 9}} {
		ctx := h.p.NewContext(pkgcontext.Background())
		ac := newAC(c.start, 0)
		r := &ac.StateData().Regs
		r.Fs_base, r.Rdx, r.Rbx = tlsBase, 8, 0x1100
		if nr := h.syscall(ctx, mm, ac); nr != c.nr || r.Rdi != c.rdi {
			t.Errorf("from %#x: syscall %d rdi %#x, want %d and %#x", c.start, nr, r.Rdi, c.nr, c.rdi)
		}
		ctx.Release()
	}
}
