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

package ebpf

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

// watched is a program whose map release is observable: freed is set when the
// last reference is dropped.
type watched struct {
	p     *Program
	freed atomic.Bool
}

func newWatched(reg *Registry, total *atomic.Int64) *watched {
	w := &watched{p: &Program{}}
	w.p.Own(reg, [16]byte{}, 0, 0, false)
	w.p.SetVerified(nil, 0, nil, 0, func() {
		if !w.freed.CompareAndSwap(false, true) {
			panic("program freed twice")
		}
		total.Add(1)
	})
	w.p.IncRef() // the fd's reference
	return w
}

func TestProgListLifetime(t *testing.T) {
	reg := NewRegistry()
	var freed atomic.Int64
	w := newWatched(reg, &freed)
	l := NewProgList([]*Program{w.p})
	w.p.DecRef() // the fd closes: only the list holds the program
	if w.freed.Load() {
		t.Fatal("program freed while the list holds it")
	}
	l.Retain()
	l.Release()
	if w.freed.Load() {
		t.Fatal("program freed while the list is referenced")
	}
	l.Release()
	if !w.freed.Load() || freed.Load() != 1 {
		t.Fatal("program not freed with the last list reference")
	}
}

func TestProgListRefAcquireAfterReplace(t *testing.T) {
	reg := NewRegistry()
	var freed atomic.Int64
	w := newWatched(reg, &freed)
	var r ProgListRef
	if !r.Empty() || r.Acquire() != nil {
		t.Fatal("zero ProgListRef is not empty")
	}
	r.Replace(NewProgList([]*Program{w.p}))
	w.p.DecRef()
	held := r.Acquire()
	r.Replace(nil)
	if w.freed.Load() {
		t.Fatal("program freed while a run holds the list")
	}
	if r.Acquire() != nil || !r.Empty() {
		t.Fatal("list still published after Replace(nil)")
	}
	held.Release()
	if !w.freed.Load() {
		t.Fatal("program not freed after the run ended")
	}
}

// TestProgListConcurrentReplace replaces and detaches the list while many
// goroutines run: nothing a run holds may be freed, and everything is freed
// once the runs are over.
func TestProgListConcurrentReplace(t *testing.T) {
	reg := NewRegistry()
	var freed atomic.Int64
	var r ProgListRef
	const readers, rounds = 8, 3000

	var made atomic.Int64
	publish := func() {
		a, b := newWatched(reg, &freed), newWatched(reg, &freed)
		made.Add(2)
		r.Replace(NewProgList([]*Program{a.p, b.p}))
		a.p.DecRef()
		b.p.DecRef()
	}
	publish()

	var stop atomic.Bool
	var wg sync.WaitGroup
	var runs atomic.Int64
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				l := r.Acquire()
				if l == nil {
					runtime.Gosched()
					continue
				}
				for _, p := range l.Progs() {
					if p.refs.Load() <= 0 {
						t.Error("a held program lost its last reference")
						return
					}
				}
				runtime.Gosched()
				for _, p := range l.Progs() {
					if p.refs.Load() <= 0 {
						t.Error("a held program lost its last reference during the run")
						return
					}
				}
				l.Release()
				runs.Add(1)
			}
		}()
	}
	// Keep replacing until the readers have overlapped with it: on a loaded
	// machine they may not start before the last round (as in lifetime_test.go).
	for i := 0; i < rounds || (runs.Load() < 1000 && !t.Failed()); i++ {
		if i%5 == 4 {
			r.Replace(nil) // detach
		}
		publish()
	}
	stop.Store(true)
	wg.Wait()
	r.Replace(nil)
	if freed.Load() != made.Load() {
		t.Errorf("freed %d programs of %d made", freed.Load(), made.Load())
	}
	if runs.Load() == 0 {
		t.Error("no run completed")
	}
}
