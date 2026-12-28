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

package ebpfhooks

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
)

// watchedProg is a program whose map release (the last reference going away)
// is recorded.
type watchedProg struct {
	p     *ebpf.Program
	freed atomic.Bool
	peer  *watchedProg
}

// watchRegistry tracks every watched program, by its code.
type watchRegistry struct {
	reg   *ebpf.Registry
	codes sync.Map // *ebpf.Code -> *watchedProg
	made  atomic.Int64
	freed atomic.Int64
}

// newPair returns two watched programs holding one reference each (the fds').
func (r *watchRegistry) newPair() (*watchedProg, *watchedProg) {
	mk1 := func() *watchedProg {
		w := &watchedProg{p: program(linux.BPF_PROG_TYPE_CGROUP_SOCK, false,
			ctxld(2, 4, ctx.SockFamily, ctx.Scalar), mov64i(0, 1), exit())}
		w.p.Own(r.reg, [linux.BPF_OBJ_NAME_LEN]byte{}, 0, 0, false)
		w.p.SetVerified(w.p.Code(), 0, nil, 0, func() {
			if !w.freed.CompareAndSwap(false, true) {
				panic("program freed twice")
			}
			r.freed.Add(1)
		})
		w.p.IncRef()
		r.codes.Store(w.p.Code(), w)
		r.made.Add(1)
		return w
	}
	a, b := mk1(), mk1()
	a.peer, b.peer = b, a
	return a, b
}

// probeCtx checks, before each program of a run, that nothing the run holds
// has been freed: BeforeProgram runs inside the run, between its programs.
type probeCtx struct {
	*SockCtx
	reg *watchRegistry
	t   *testing.T
}

func (c *probeCtx) BeforeProgram(code *ebpf.Code) {
	v, ok := c.reg.codes.Load(code)
	if !ok {
		return
	}
	w := v.(*watchedProg)
	runtime.Gosched()
	if w.freed.Load() || (w.peer != nil && w.peer.freed.Load()) {
		c.t.Error("a program (and its maps) was released during a run that holds it")
	}
}

// liveCgroup is a Cgroup whose effective list is replaced while runs go on.
type liveCgroup struct{ ref ebpf.ProgListRef }

func (c *liveCgroup) AcquireEffectiveBPF(at ebpf.CgroupAttachType) *ebpf.ProgList {
	return c.ref.Acquire()
}

// TestRunsHoldTheirPrograms detaches and replaces a cgroup's programs while
// many goroutines run them: no program may be released while a run holds it,
// and all are released once the runs are over.
func TestRunsHoldTheirPrograms(t *testing.T) {
	wr := &watchRegistry{reg: ebpf.NewRegistry()}
	r := newTestRunner()
	cg := &liveCgroup{}
	publish := func() {
		a, b := wr.newPair()
		cg.ref.Replace(ebpf.NewProgList([]*ebpf.Program{a.p, b.p}))
		// The fds close: the cgroup's list holds the only references.
		a.p.DecRef()
		b.p.DecRef()
	}
	publish()

	var stop atomic.Bool
	var wg sync.WaitGroup
	var runs atomic.Int64
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cx := &probeCtx{SockCtx: &SockCtx{Family: linux.AF_INET}, reg: wr, t: t}
			for !stop.Load() {
				r.RunCgroup(ebpf.CGROUP_INET_SOCK_CREATE, cg, cx, 0)
				runs.Add(1)
			}
		}()
	}
	// Keep changing the list until the runners have overlapped with it: on a
	// loaded machine the goroutines may not start before 2000 replacements.
	for i := 0; i < 2000 || runs.Load() < 1000; i++ {
		if i%4 == 3 {
			cg.ref.Replace(nil) // detach
		}
		publish()
	}
	stop.Store(true)
	wg.Wait()
	cg.ref.Replace(nil)
	if wr.freed.Load() != wr.made.Load() {
		t.Errorf("%d of %d programs released at the end", wr.freed.Load(), wr.made.Load())
	}
	if runs.Load() == 0 {
		t.Error("no run completed")
	}
}

// TestSocketFilterRunsHoldTheirProgram detaches and re-attaches a socket
// filter, and releases the socket, while packets are filtered.
func TestSocketFilterRunsHoldTheirProgram(t *testing.T) {
	wr := &watchRegistry{reg: ebpf.NewRegistry()}
	r := newTestRunner()
	var f SocketFilter
	set := func() {
		a, b := wr.newPair()
		a.peer = nil
		f.mu.Lock()
		f.setLocked(wr.reg, ebpf.NewProgList([]*ebpf.Program{a.p}))
		f.mu.Unlock()
		a.p.DecRef()
		b.p.DecRef() // unused peer
	}
	set()

	var stop atomic.Bool
	var wg sync.WaitGroup
	var runs atomic.Int64
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cx := &probeCtx{SockCtx: &SockCtx{Family: linux.AF_INET}, reg: wr, t: t}
			for !stop.Load() {
				f.Run(r, cx, 100, 0)
				runs.Add(1)
			}
		}()
	}
	for i := 0; i < 2000 || runs.Load() < 1000; i++ {
		switch i % 3 {
		case 0:
			f.Release()
		case 1:
			f.Detach()
		}
		set()
	}
	stop.Store(true)
	wg.Wait()
	f.Release()
	// The unused peers are freed with their last fd reference, the filters'
	// programs with the last run.
	if wr.freed.Load() != wr.made.Load() {
		t.Errorf("%d of %d programs released at the end", wr.freed.Load(), wr.made.Load())
	}
}

func TestSocketFilterInheritance(t *testing.T) {
	wr := &watchRegistry{reg: ebpf.NewRegistry()}
	a, _ := wr.newPair()
	listener := NewSockState(owner{1, 1}, 1000, nil, linux.AF_INET, 1, 6)
	listener.filter.mu.Lock()
	listener.filter.setLocked(wr.reg, ebpf.NewProgList([]*ebpf.Program{a.p}))
	listener.filter.mu.Unlock()
	a.p.DecRef() // the fd closes: the listener's filter holds the program

	accepted := OwnerState(listener.Clone())
	never := OwnerState(listener.Clone())
	if !accepted.Filter().Attached() || !never.Filter().Attached() {
		t.Fatal("a cloned socket does not inherit the listener's filter")
	}

	// A connection nobody accepts releases its share with its endpoint.
	never.Release()
	if never.Filter().Attached() {
		t.Error("the unaccepted connection kept the filter after its endpoint was cleaned up")
	}
	never.Release() // idempotent

	// An accepted socket keeps it until it is closed, whatever its endpoint does.
	accepted.Accepted()
	accepted.Release()
	if !accepted.Filter().Attached() {
		t.Error("the accepted socket lost its filter when its endpoint was cleaned up")
	}

	// The listener goes away first: the accepted socket still filters.
	listener.Filter().Release()
	if a.freed.Load() {
		t.Error("program freed while an accepted socket still holds the filter")
	}
	cx := &SockCtx{Family: linux.AF_INET}
	if n := accepted.Filter().Run(newTestRunner(), cx, 100, 0); n != 1 {
		t.Errorf("filter result %d, want 1 (the program returns 1: keep one byte)", n)
	}
	accepted.Filter().Release()
	if !a.freed.Load() {
		t.Error("program not released with the last socket")
	}
}

// TestSandboxRunnerIsTheHolder checks that the sandbox's runner carries the
// registry whose attach counts gate the hook sites.
func TestSandboxRunnerIsTheHolder(t *testing.T) {
	reg := ebpf.NewRegistry()
	r := NewSandboxRunner(reg, ebpf.NewCPUSlots(1), testClock{})
	if SandboxRunner() != r {
		t.Fatal("SandboxRunner is not the runner just made")
	}
	if r.Attached(ebpf.CGROUP_INET_SOCK_CREATE) {
		t.Error("attached with nothing attached")
	}
	reg.AttachChange(ebpf.CGROUP_INET_SOCK_CREATE, 1)
	if !r.Attached(ebpf.CGROUP_INET_SOCK_CREATE) {
		t.Error("not attached after an attach")
	}
	reg.AttachChange(ebpf.CGROUP_INET_SOCK_CREATE, -1)
	sandboxRunner.Store(nil)
}
