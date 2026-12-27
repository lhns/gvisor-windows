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
	"math"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/atomicbitops"
)

// Program lifetime across runs. Linux keeps a program (and, through it, the
// maps it uses) alive for the whole of a run with RCU: effective arrays and
// sk_filter are freed after a grace period. Go has no RCU, so every place a
// run reads a program from (a cgroup's effective array, a socket's filter, an
// xt_bpf rule) publishes an immutable ProgList through a ProgListRef, and a
// run holds the list with one atomic add (Acquire) and drops it with another
// (Release). A list owns one reference on each of its programs, so what a run
// holds can neither lose its programs nor their maps, however the publisher
// detaches, replaces or releases it meanwhile.
//
// This was chosen over an epoch scheme because it needs no shared grace-period
// state, no waiting writer and no per-CPU registration: a writer just drops its
// own reference and the last run frees. The cost is two atomic adds on a cache
// line shared by the runs of one cgroup or socket, paid only where a program
// is attached.

// listDead is what the reference count of a list whose last reference was
// dropped is set to, so that a reader that raced with that drop cannot
// resurrect it.
const listDead = math.MinInt64 / 2

// ProgList is an immutable list of programs that stays alive while it is
// referenced. Each program in it is referenced once for the list.
type ProgList struct {
	refs  atomicbitops.Int64
	progs []*Program
}

// NewProgList returns a list of progs (not modified afterwards by the caller)
// with one reference, owned by the caller. It takes its own reference on each
// program, so the caller still owns the references it holds on them.
func NewProgList(progs []*Program) *ProgList {
	for _, p := range progs {
		p.IncRef()
	}
	l := &ProgList{progs: progs}
	l.refs.Store(1)
	return l
}

// Progs returns the programs, which the caller must not modify. They stay
// valid while the caller holds a reference on the list.
func (l *ProgList) Progs() []*Program { return l.progs }

// Retain takes another reference; the caller must already hold one.
func (l *ProgList) Retain() { l.refs.Add(1) }

// Release drops a reference. The last one drops the programs'.
func (l *ProgList) Release() {
	if l.refs.Add(-1) == 0 && l.refs.CompareAndSwap(0, listDead) {
		for _, p := range l.progs {
			p.DecRef()
		}
	}
}

// tryAcquire takes a reference unless the list was already freed.
func (l *ProgList) tryAcquire() bool {
	if l.refs.Add(1) > 0 {
		return true
	}
	l.refs.Add(-1)
	return false
}

// ProgListRef publishes a ProgList: the one place a ProgList is held for
// readers that take no lock. The zero value holds nothing. It owns one
// reference on the list it holds.
type ProgListRef struct {
	p atomic.Pointer[ProgList]
}

// Acquire returns the current list with a reference taken for the caller (who
// must Release it), or nil if there is none.
func (r *ProgListRef) Acquire() *ProgList {
	for {
		l := r.p.Load()
		if l == nil || l.tryAcquire() {
			return l
		}
		// l was replaced and freed between the load and the acquire.
	}
}

// Empty reports whether no list is published: one atomic load.
func (r *ProgListRef) Empty() bool { return r.p.Load() == nil }

// Replace publishes l (nil for none), taking over the caller's reference on
// it, and drops the reference on the list it replaces.
func (r *ProgListRef) Replace(l *ProgList) {
	if old := r.p.Swap(l); old != nil {
		old.Release()
	}
}
