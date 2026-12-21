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
	"container/list"
	"crypto/sha256"
	"slices"
	"sync"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// Shared veneers (ADR 0025).
//
// A veneer with displaced instructions after the syscall is where the syscall
// returns to, and a fork child with a new address space resumes there: every
// address space puts the veneer of a site (address and original bytes) at the same
// address, which the platform-wide registry hands out.
//
// The space is reclaimed. An address space holds every veneer it got until it is
// released or emptied, unmaps included: a thread stopped in a syscall, or a signal
// frame, may still return into the veneer of a site that is no longer mapped, and
// the platform sees neither. A cached patch state holds the veneers it lists. A
// veneer nobody holds keeps its address (a fork child that maps its text after its
// parent's release finds it there) until the space is needed: only when the area
// has no room left are the idle veneers given up, the longest idle first.

// veneerTop is the end of the shared veneer area (a variable for tests), and
// veneerTop2 the end of its overflow (ADR 0073; tests set it to
// stubasm.VeneersShared2 for none).
var (
	veneerTop  = stubasm.Veneers + stubasm.VeneersSize
	veneerTop2 = stubasm.VeneersShared2 + stubasm.VeneersShared2Size
)

// veneerOverflowOnly (WINSTUB_VENEER_OVERFLOW_ONLY=1, tests and CI only) puts
// every shared veneer in the overflow, to run everything against it.
var veneerOverflowOnly = envOn("WINSTUB_VENEER_OVERFLOW_ONLY", false)

// inShared reports whether [lo,hi) overlaps the shared veneers (either part).
func inShared(lo, hi uint64) bool {
	return lo < veneerTop && hi > stubasm.VeneersShared || lo < veneerTop2 && hi > stubasm.VeneersShared2
}

// inOverflow reports whether [a, a+n) lies in the overflow part of the shared
// veneers (a section of its own per process).
func inOverflow(a, n uint64) bool {
	return a >= stubasm.VeneersShared2 && a+n <= stubasm.VeneersShared2+stubasm.VeneersShared2Size && a+n >= a
}

// veneerRegistry hands out the addresses of the shared veneers.
type veneerRegistry struct {
	mu   sync.Mutex
	next uint64 // never handed out from here up
	m    map[veneerKey]*sharedVen
	free []rng      // given back, sorted, never adjacent
	idle *list.List // of *sharedVen without holders, the longest idle first
}

type veneerKey struct {
	addr uint64
	hash [32]byte
}

// sharedVen is one veneer of the registry. refs and idle are guarded by the
// registry's mu.
type sharedVen struct {
	key      veneerKey
	va, vlen uint64
	refs     int
	idle     *list.Element
}

// sharedVeneer returns the veneer for the window at addr with the given original
// bytes, allocating vlen bytes for it if it has no place; nil if the area is full.
// as holds it from now on. The caller holds as.mu.
func (as *addressSpace) sharedVeneer(addr uint64, window []byte, vlen uint64) *sharedVen {
	v, _ := as.sharedVeneerHeld(addr, window, vlen)
	return v
}

// sharedVeneerHeld is sharedVeneer, and reports whether as holds the veneer only
// from now on (unholdVeneer undoes that).
func (as *addressSpace) sharedVeneerHeld(addr uint64, window []byte, vlen uint64) (*sharedVen, bool) {
	k := veneerKey{addr: addr, hash: sha256.Sum256(window)}
	r := &as.p.veneers
	r.mu.Lock()
	v, ok := r.m[k]
	if !ok {
		va := r.alloc(vlen)
		if va == 0 {
			r.mu.Unlock()
			if profkeys.On {
				profkeys.Count("winstub syscall site: shared veneer area full", 0)
			}
			return nil, false
		}
		if r.m == nil {
			r.m = map[veneerKey]*sharedVen{}
		}
		v = &sharedVen{key: k, va: va, vlen: vlen}
		r.m[k] = v
	}
	if as.vheld[v] {
		r.mu.Unlock()
		return v, false
	}
	r.refLocked(v)
	r.mu.Unlock()
	if as.vheld == nil {
		as.vheld = map[*sharedVen]bool{}
	}
	as.vheld[v] = true
	return v, true
}

// holdVeneers makes as hold the veneers of l (which their owner holds). The
// caller holds as.mu.
func (as *addressSpace) holdVeneers(l []sharedRec) {
	r := &as.p.veneers
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, sh := range l {
		if as.vheld[sh.v] {
			continue
		}
		r.refLocked(sh.v)
		if as.vheld == nil {
			as.vheld = map[*sharedVen]bool{}
		}
		as.vheld[sh.v] = true
	}
}

// unholdVeneer gives up a veneer that sharedVeneerHeld made as hold. The caller
// holds as.mu.
func (as *addressSpace) unholdVeneer(v *sharedVen) {
	r := &as.p.veneers
	r.mu.Lock()
	r.unrefLocked(v)
	r.mu.Unlock()
	delete(as.vheld, v)
}

// dropVeneers gives up every veneer as holds: no thread of as runs or will run
// guest code of its owner (Release, or the stub is emptied or terminated).
func (as *addressSpace) dropVeneers() {
	as.mu.Lock()
	held := as.vheld
	as.vheld = nil
	as.mu.Unlock()
	r := &as.p.veneers
	r.mu.Lock()
	defer r.mu.Unlock()
	for v := range held {
		r.unrefLocked(v)
	}
}

// holdSnap and releaseSnap count a cached patch state's hold on its veneers.
func (r *veneerRegistry) holdSnap(l []sharedRec) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, sh := range l {
		r.refLocked(sh.v)
	}
}

func (r *veneerRegistry) releaseSnap(l []sharedRec) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, sh := range l {
		r.unrefLocked(sh.v)
	}
}

func (r *veneerRegistry) refLocked(v *sharedVen) {
	if v.refs++; v.idle != nil {
		r.idle.Remove(v.idle)
		v.idle = nil
	}
}

func (r *veneerRegistry) unrefLocked(v *sharedVen) {
	if v.refs--; v.refs == 0 {
		if r.idle == nil {
			r.idle = list.New()
		}
		v.idle = r.idle.PushBack(v)
	}
}

// alloc returns the address of vlen free bytes, or 0. The caller holds r.mu.
func (r *veneerRegistry) alloc(vlen uint64) uint64 {
	if r.next == 0 {
		r.next = stubasm.VeneersShared
		if veneerOverflowOnly && veneerTop2 > stubasm.VeneersShared2 {
			r.next = stubasm.VeneersShared2
		}
	}
	for {
		for i, f := range r.free {
			if f.hi-f.lo >= vlen {
				if r.free[i].lo += vlen; r.free[i].lo == f.hi {
					r.free = append(r.free[:i], r.free[i+1:]...)
				}
				return f.lo
			}
		}
		top := veneerTop
		if r.next >= stubasm.VeneersShared2 {
			top = veneerTop2
		}
		if r.next+vlen <= top {
			va := r.next
			r.next += vlen
			return va
		}
		// The first part is full: its tail stays free space, and allocation goes on in
		// the overflow (ADR 0073).
		if r.next < stubasm.VeneersShared2 && veneerTop2 > stubasm.VeneersShared2 {
			if r.next < veneerTop {
				r.giveBack(rng{r.next, veneerTop})
			}
			r.next = stubasm.VeneersShared2
			continue
		}
		// Full: give up the veneer idle the longest.
		if r.idle == nil || r.idle.Len() == 0 {
			return 0
		}
		v := r.idle.Remove(r.idle.Front()).(*sharedVen)
		v.idle = nil
		delete(r.m, v.key)
		r.giveBack(rng{v.va, v.va + v.vlen})
		if profkeys.On {
			profkeys.Count("winstub syscall site: shared veneer space reused", 0)
		}
	}
}

// giveBack adds x to the free ranges, merging neighbours (and the top).
func (r *veneerRegistry) giveBack(x rng) {
	i := 0
	for i < len(r.free) && r.free[i].hi < x.lo {
		i++
	}
	if i < len(r.free) && r.free[i].hi == x.lo {
		x.lo = r.free[i].lo
		r.free = append(r.free[:i], r.free[i+1:]...)
	}
	if i < len(r.free) && r.free[i].lo == x.hi {
		x.hi = r.free[i].hi
		r.free = append(r.free[:i], r.free[i+1:]...)
	}
	if x.hi == r.next {
		r.next = x.lo
		return
	}
	r.free = append(r.free, rng{})
	copy(r.free[i+1:], r.free[i:])
	r.free[i] = x
}

// veneerSlot is a veneer's place as a text cache on disk records it (ADR 0067).
type veneerSlot struct {
	key      veneerKey
	va, vlen uint64
}

// valid reports whether the slot lies in the shared veneer area.
func (s veneerSlot) valid() bool {
	if s.vlen == 0 || s.va+s.vlen <= s.va {
		return false
	}
	return s.va >= stubasm.VeneersShared && s.va+s.vlen <= veneerTop || s.va >= stubasm.VeneersShared2 && s.va+s.vlen <= veneerTop2
}

// reserve gives each slot its address before anything is allocated, so that the
// entries on disk that name them stay valid (ADR 0067). The slots are valid and do
// not overlap; they are held by nobody, as veneers nobody holds are, and are given up
// by the same rule (the longest idle first, the order of l). It returns false, and
// changes nothing, if the registry has been used or a slot is not usable.
func (r *veneerRegistry) reserve(l []veneerSlot) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.next != 0 || len(r.m) != 0 {
		return false
	}
	byVA := slices.Clone(l)
	slices.SortFunc(byVA, func(a, b veneerSlot) int { return cmpU64(a.va, b.va) })
	next := stubasm.VeneersShared
	seen := map[veneerKey]bool{}
	for _, s := range byVA {
		if !s.valid() || s.va < next || seen[s.key] {
			return false
		}
		seen[s.key] = true
		next = s.va + s.vlen
	}
	if len(l) == 0 {
		return true
	}
	at := uint64(stubasm.VeneersShared)
	for _, s := range byVA {
		if at < stubasm.VeneersShared2 && s.va >= stubasm.VeneersShared2 {
			// (the gap between the two parts is not veneer space)
			if at < veneerTop {
				r.free = append(r.free, rng{at, veneerTop})
			}
			at = stubasm.VeneersShared2
		}
		if s.va > at {
			r.free = append(r.free, rng{at, s.va})
		}
		at = s.va + s.vlen
	}
	r.next = at
	r.m = make(map[veneerKey]*sharedVen, len(l))
	r.idle = list.New()
	for _, s := range l {
		v := &sharedVen{key: s.key, va: s.va, vlen: s.vlen}
		v.idle = r.idle.PushBack(v)
		r.m[s.key] = v
	}
	return true
}

// find returns the veneer of the window at addr that has the place va, vlen, or nil.
func (r *veneerRegistry) find(addr uint64, window []byte, va, vlen uint64) *sharedVen {
	r.mu.Lock()
	defer r.mu.Unlock()
	if v := r.m[veneerKey{addr: addr, hash: sha256.Sum256(window)}]; v != nil && v.va == va && v.vlen == vlen {
		return v
	}
	return nil
}

// stats returns the bytes of the shared veneer area handed out and held.
func (r *veneerRegistry) stats() (used, held uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.next >= stubasm.VeneersShared2 {
		used = veneerTop - stubasm.VeneersShared + r.next - stubasm.VeneersShared2
	} else if r.next != 0 {
		used = r.next - stubasm.VeneersShared
	}
	for _, f := range r.free {
		used -= f.hi - f.lo
	}
	for _, v := range r.m {
		if v.refs > 0 {
			held += v.vlen
		}
	}
	return
}
