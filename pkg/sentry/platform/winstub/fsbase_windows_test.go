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
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// TestFSBaseLostSilent counts lost %fs bases that do not fault. Guest threads
// read %fs:(%rdx) in a loop; the bare operand (rdx, without the base) is a mapped
// canary page, so a thread whose base Windows dropped reads the canary instead of
// its own value, and reports it. Phases: threads alone, more threads than CPUs
// (descheduling), with a thread making debug events (with and without
// preRepairOthers), and with interrupts. Native mode only: rewrite mode never
// keeps the guest's base in the CPU.
func TestFSBaseLostSilent(t *testing.T) {
	h := newHarness(t)
	if h.p.fsRewrite {
		t.Skip("rewrite mode: the guest's fs base is never in the CPU")
	}
	const (
		canaryAt = 0x3000000 // the bare operand
		fsBase0  = 0x5000000 // thread i: base fsBase0+i*pageSz, so its value lies at canaryAt+fsBase0+i*pageSz
		good     = 0x600D600D600D600D
		bad      = 0xBAD0BAD0BAD0BAD0
		iters    = 1 << 18 // %fs reads between two progress syscalls
		dur      = 5 * time.Second
	)
	a := &asm{base: textBase}
	a.emit(bytes.Repeat([]byte{0x90}, 64)...) // (the sites in the first bytes of a text range are handled by the debugger)
	rel8 := func(at, to uint64) byte { return byte(int8(int64(to) - int64(at+2))) }
	top := a.emit(0xb9)
	a.emit(le32(iters)...)                  // mov $iters,%ecx
	inner := a.emit(0x64, 0x48, 0x8b, 0x02) // mov %fs:(%rdx),%rax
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
	evSite := a.emit(0x0f, 0x0b) // ud2: one debug event per run
	a.emit(0xeb, rel8(a.pc(), evSite))

	type counts struct{ rounds, misses, intrs, events int64 }
	run := func(t *testing.T, threads int, events, intr, preRepair bool) counts {
		mm := h.newMM()
		h.mapAt(mm, textBase, h.pages(a.b, 1), rx)
		h.mapAt(mm, canaryAt, h.pages(bytes.Repeat(le64(bad), pageSz/8), 1), rw)
		h.mapAt(mm, canaryAt+fsBase0, h.pages(bytes.Repeat(le64(good), threads*pageSz/8), threads), rw)
		as := mm.as.(*addressSpace)
		old := h.p.preRepair
		h.p.preRepair = preRepair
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
				ac := newAC(top, 0)
				r := &ac.StateData().Regs
				r.Fs_base, r.Rdx, r.Rbx = fsBase0+uint64(i)*pageSz, canaryAt, good
				for !stop.Load() {
					_, _, err := ctxs[i].Switch(pkgcontext.Background(), mm, ac, -1)
					switch {
					case err == nil && r.Orig_rax == 500:
						atomic.AddInt64(&c.rounds, 1)
						r.Rax = 0
					case err == nil && r.Orig_rax == 501 && r.Rdi == bad:
						atomic.AddInt64(&c.misses, 1)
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
		t.Logf("FSSILENT %s: %d threads on %d CPUs, %d progress rounds (%d reads), %d silent misses, %d interrupts, %d ud2 events; debug events %d, repairs %d, reloaded ahead %d",
			t.Name(), threads, runtime.NumCPU(), c.rounds, c.rounds*iters, c.misses, c.intrs, c.events,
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
		t.Run(ph.name, func(t *testing.T) {
			if m := run(t, ph.threads, ph.events, ph.intr, ph.preRepair).misses; ph.preRepair {
				total += m
			}
		})
	}
	// The phase without pre-repair only shows the mechanism; the others must be clean.
	if total > 0 {
		t.Errorf("%d %%fs reads went to the bare operand without a fault (FSSILENT lines)", total)
	}
}
