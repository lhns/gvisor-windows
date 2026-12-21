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
	"errors"
	"fmt"
	"log"
	"maps"
	"reflect"
	"slices"
	"sort"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// What one patch changed (ADR 0034).
//
// An address space only takes a cached patch when its history equals the history
// before that patch, and its patch state then equals the state before the patch
// (moved by the region deltas). So an entry keeps only what its patch changed: a
// journal records, while a piece is patched, every map key, stub-area range, list
// record and text view the patch writes, and the delta holds their values after it.
// Taking the entry applies the delta on top of the address space's own state, which
// costs in proportion to the piece, not to everything mapped before it.

// The maps of the patch state, by index in journal.keys and patchSnap.gone.
const (
	mSite = iota
	mRestart
	mUD2
	mTailExact
	mFSUD2
	mFSSplit
	mTails
	mHeads
	mTextData
	mFSWhy
	mEdges
	nMaps
)

// journal is what a patch in progress has written (as.jr; nil when no patch is
// journaled).
type journal struct {
	keys    [nMaps][]uint64
	fsKeys  []fsKey
	area    []rng
	views   []uint64 // starts of text views mapped or written
	fsVen   []*fsVenInfo
	relGone []uint64 // relAt records removed (at)
	shGone  []uint64 // shared veneers removed (w0)
	inPlace bool     // fixHead ran
	bad     string   // the delta cannot be described (the entry keeps no state)
	// lengths of the lists before the patch
	absLen, relLen, shLen int
	check                 *fullState // deltaCheck
}

// deltaCheck compares every delta with a full comparison of the state before and
// after the patch (set by the tests); deltaBad counts the differences.
var (
	deltaCheck bool
	deltaBad   atomic.Uint64
)

func (as *addressSpace) jot(m int, k uint64) {
	if as.jr != nil {
		as.jr.keys[m] = append(as.jr.keys[m], k)
	}
}

// jrOld returns how many records at the start of relAt (shared: of the shared
// veneers) are from before the patch, before a removal pass over the list.
func (as *addressSpace) jrOld(shared bool) int {
	j := as.jr
	if j == nil {
		return 0
	}
	if shared {
		return j.shLen - len(j.shGone)
	}
	return j.relLen - len(j.relGone)
}

// jotGone records a record removed from relAt or shared; added: the patch added
// it itself, which a delta cannot describe.
func (as *addressSpace) jotGone(shared, added bool, k uint64) {
	j := as.jr
	if j == nil {
		return
	}
	if added {
		j.bad = "a record added and removed in one patch"
	}
	if shared {
		j.shGone = append(j.shGone, k)
	} else {
		j.relGone = append(j.relGone, k)
	}
}

func (as *addressSpace) jotArea(lo uint64, n int) {
	if as.jr != nil && n > 0 {
		as.jr.area = append(as.jr.area, rng{lo, lo + uint64(n)})
	}
}

// jotViews records the text views of the section of v (a write to it shows in all).
func (as *addressSpace) jotViews(v *view) {
	if as.jr == nil {
		return
	}
	for _, w := range as.views {
		if w == v || v.priv != nil && w.priv == v.priv {
			as.jr.views = append(as.jr.views, w.lo)
		}
	}
}

// startJournal starts recording what the patch about to run changes. The caller
// holds as.mu.
func (as *addressSpace) startJournal() {
	as.jr = &journal{absLen: len(as.absAt), relLen: len(as.relAt), shLen: len(as.shared)}
	if deltaCheck {
		as.jr.check = as.fullState()
	}
}

// endJournal ends the journal and returns the delta of the patch, its size for the
// cache's bound, or nil and why not. Every text section of the delta becomes
// shared with the cache. The caller holds as.mu.
func (as *addressSpace) endJournal() (*patchSnap, int, string) {
	j := as.jr
	as.jr = nil
	if j.bad != "" {
		return nil, 0, j.bad
	}
	nAdded := func(now, before, gone int) int { return now - (before - gone) }
	s := &patchSnap{
		nsites: as.nsites, vcur: as.vcur, fcur: as.fcur, ftop: as.ftop, gcur: as.gcur, gcommit: as.gcommit, pins: as.pins,
		siteCache: map[uint64]siteInfo{}, restartAt: map[uint64]uint64{}, ud2Sites: map[uint64]bool{}, tailExact: map[uint64]bool{},
		fsCache: map[fsKey]uint64{}, fsUD2: map[uint64][]byte{}, fsSplit: map[uint64][]byte{}, tails: map[uint64][]byte{},
		heads: map[uint64][]byte{}, textData: map[uint64]textInfo{}, fsWhy: map[uint64]string{}, edges: map[uint64]edge{},
		inPlace: j.inPlace, veneers: &as.p.veneers,
	}
	// as.absAt holds only what this patch recorded: nothing reads the fields of earlier
	// patches (the cached deltas keep theirs, and the stub area holds the values).
	s.absAt = slices.Clone(as.absAt[j.absLen:])
	as.absAt = as.absAt[:j.absLen]
	nr := nAdded(len(as.relAt), j.relLen, len(j.relGone))
	ns := nAdded(len(as.shared), j.shLen, len(j.shGone))
	if nr < 0 || ns < 0 || nr > len(as.relAt) || ns > len(as.shared) {
		return nil, 0, "records added and removed again"
	}
	s.relAt = slices.Clone(as.relAt[len(as.relAt)-nr:])
	s.shared = slices.Clone(as.shared[len(as.shared)-ns:])
	s.goneRel, s.goneShared = slices.Clone(j.relGone), slices.Clone(j.shGone)
	s.fsVen = slices.Clone(j.fsVen)
	sort.SliceStable(s.fsVen, func(a, b int) bool { return s.fsVen[a].lo < s.fsVen[b].lo })
	goneSeen := map[[2]uint64]bool{}
	take := func(m int, k uint64) {
		var ok bool
		switch m {
		case mSite:
			var v siteInfo
			if v, ok = as.siteCache[k]; ok {
				s.siteCache[k] = v
			}
		case mRestart:
			var v uint64
			if v, ok = as.restartAt[k]; ok {
				s.restartAt[k] = v
			}
		case mUD2:
			var v bool
			if v, ok = as.ud2Sites[k]; ok {
				s.ud2Sites[k] = v
			}
		case mTailExact:
			var v bool
			if v, ok = as.tailExact[k]; ok {
				s.tailExact[k] = v
			}
		case mFSUD2:
			var v []byte
			if v, ok = as.fsUD2[k]; ok {
				s.fsUD2[k] = v
			}
		case mFSSplit:
			var v []byte
			if v, ok = as.fsSplit[k]; ok {
				s.fsSplit[k] = v
			}
		case mTails:
			var v []byte
			if v, ok = as.tails[k]; ok {
				s.tails[k] = v
			}
		case mHeads:
			var v []byte
			if v, ok = as.heads[k]; ok {
				s.heads[k] = v
			}
		case mTextData:
			var v textInfo
			if v, ok = as.textData[k]; ok {
				s.textData[k] = v
			}
		case mFSWhy:
			var v string
			if v, ok = as.fsWhy[k]; ok {
				s.fsWhy[k] = v
			}
		case mEdges:
			var v edge
			if v, ok = as.edges[k]; ok {
				s.edges[k] = v
			}
		}
		if !ok && !goneSeen[[2]uint64{uint64(m), k}] {
			goneSeen[[2]uint64{uint64(m), k}] = true
			s.gone[m] = append(s.gone[m], k)
		}
	}
	for m := range nMaps {
		for _, k := range j.keys[m] {
			take(m, k)
		}
	}
	fsGone := map[fsKey]bool{}
	fsc := as.fsCacheMap()
	for _, k := range j.fsKeys {
		if isStub(k.addr) {
			return nil, 0, "an %fs cache key in the stub area" // (fsPending moves keys by region, not like stub addresses)
		}
		if v, ok := fsc[k]; ok {
			s.fsCache[k] = v
		} else if !fsGone[k] {
			fsGone[k] = true
			s.goneFS = append(s.goneFS, k)
		}
	}

	// The stub area: the ranges written, merged, without the veneers shared veneers
	// added (one piece each: relocation moves them), and those pieces.
	var own []rng
	ownVA := map[uint64]bool{}
	for _, sh := range s.shared {
		own = append(own, rng{sh.va, sh.va + sh.vlen})
		ownVA[sh.va] = true
	}
	var old []rng // the shared veneers of the state before (built when first needed)
	oldDone := false
	in := func(l []rng, a uint64, n uint64) bool {
		return slices.ContainsFunc(l, func(r rng) bool { return a < r.hi && r.lo < a+n })
	}
	inOld := func(a, n uint64) bool { // (shared veneers live in their own part of the area)
		if !inShared(a, a+n) {
			return false
		}
		if !oldDone {
			oldDone = true
			for _, sh := range as.shared[:len(as.shared)-ns] {
				if !ownVA[sh.va] {
					old = append(old, rng{sh.va, sh.va + sh.vlen})
				}
			}
		}
		return in(old, a, n)
	}
	for _, r := range mergeRanges(j.area) {
		parts := []rng{r}
		if inShared(r.lo, r.hi) {
			parts = subtractRanges(r, own) // (shared veneers live in their own part of the area)
		}
		for _, x := range parts {
			if inOld(x.lo, x.hi-x.lo) {
				return nil, 0, "a shared veneer of the state before written"
			}
			s.area = append(s.area, areaPiece{x.lo, as.fsGet(x.lo, int(x.hi-x.lo))})
		}
	}
	for _, r := range own {
		s.area = append(s.area, areaPiece{r.lo, as.fsGet(r.lo, int(r.hi-r.lo))})
	}
	slices.SortStableFunc(s.area, func(x, y areaPiece) int { return cmpU64(x.addr, y.addr) })
	inArea := func(a, n uint64) bool {
		i, _ := slices.BinarySearchFunc(s.area, a+1, func(p areaPiece, t uint64) int { return cmpU64(p.addr, t) })
		return i > 0 && a+n <= s.area[i-1].addr+uint64(len(s.area[i-1].b))
	}
	for _, a := range s.absAt {
		if !inArea(a.at, 8) {
			return nil, 0, "an address field not written"
		}
	}
	for _, sh := range s.shared {
		if sh.slot != 0 && !inArea(sh.slot, 8) {
			return nil, 0, "a shared veneer's slot not written"
		}
		if sh.post < sh.va || sh.post+8 > sh.va+sh.vlen {
			return nil, 0, "a shared veneer's continuation outside it"
		}
	}
	for _, r := range s.relAt {
		if inOld(r.target, 1) {
			return nil, 0, "a jump into a shared veneer of the state before"
		}
	}
	for k, v := range s.restartAt {
		if inOld(k, 1) || inOld(v, 1) {
			return nil, 0, "a restart address in a shared veneer of the state before"
		}
	}
	for _, vi := range s.fsVen {
		if inOld(vi.lo, vi.hi-vi.lo) {
			return nil, 0, "an %fs veneer in a shared veneer of the state before"
		}
	}

	size := len(s.area) * 32
	for _, p := range s.area {
		size += len(p.b)
	}
	slices.Sort(j.views)
	for _, lo := range slices.Compact(j.views) {
		v := as.findView(lo)
		if v == nil || v.lo != lo || !v.isText() {
			continue // (unmapped again)
		}
		// Each entry counts the sections it holds. A delta holds only the views its
		// patch mapped or wrote, and writing one that is shared copies it first
		// (ownPriv), so a section is in one entry (not in every later state, as
		// the whole states of results 3g were).
		p := v.priv
		size += int(p.size)
		p.shared = true
		s.texts = append(s.texts, textView{lo: v.lo, hi: v.hi, off: v.off, sec: dupInto(^uintptr(0), p.h), size: p.size, id: p.id})
	}
	size += 64 * (s.entries() + len(s.fsVen) + len(s.absAt) + len(s.relAt) + len(s.shared))
	s.veneers.holdSnap(s.shared)
	if j.check != nil {
		if why := as.checkDelta(j.check, s); why != "" {
			deltaBad.Add(1)
			debugf("text delta differs from the full comparison: %s", why)
		}
	}
	return s, size, ""
}

func cmpU64(a, b uint64) int {
	if a < b {
		return -1
	} else if a > b {
		return 1
	}
	return 0
}

// entries counts the map entries of s, deleted ones included.
func (s *patchSnap) entries() int {
	n := len(s.siteCache) + len(s.restartAt) + len(s.ud2Sites) + len(s.tailExact) + len(s.fsCache) + len(s.fsUD2) +
		len(s.fsSplit) + len(s.tails) + len(s.heads) + len(s.textData) + len(s.fsWhy) + len(s.edges) + len(s.goneFS)
	for _, g := range s.gone {
		n += len(g)
	}
	return n
}

// mergeRanges returns the union of l, sorted.
func mergeRanges(l []rng) []rng {
	l = slices.Clone(l)
	slices.SortFunc(l, func(a, b rng) int {
		if a.lo < b.lo {
			return -1
		} else if a.lo > b.lo {
			return 1
		}
		return 0
	})
	var out []rng
	for _, r := range l {
		if k := len(out) - 1; k >= 0 && r.lo <= out[k].hi {
			out[k].hi = max(out[k].hi, r.hi)
		} else {
			out = append(out, r)
		}
	}
	return out
}

// subtractRanges returns r without the ranges of l.
func subtractRanges(r rng, l []rng) []rng {
	out := []rng{r}
	for _, x := range l {
		var next []rng
		for _, o := range out {
			if x.hi <= o.lo || x.lo >= o.hi {
				next = append(next, o)
				continue
			}
			if o.lo < x.lo {
				next = append(next, rng{o.lo, x.lo})
			}
			if x.hi < o.hi {
				next = append(next, rng{x.hi, o.hi})
			}
		}
		out = next
	}
	return out
}

// hitFault, when set (tests), makes applying a delta fail at the named step
// ("area" or "text").
var hitFault string

// applyDelta makes s, the delta of a patch after a history that continues the one
// of as up to histAfter, at bases, part of the state of as and maps its text views.
// The stub area is written first and the text mapped next; the maps, lists and
// cursors that point into them are merged only once both are in place. A failure
// in between leaves text or stub bytes that the state does not describe, and a
// later patch could reuse them: the address space is ended (abandon). The caller
// holds as.mu.
func (as *addressSpace) applyDelta(s *patchSnap, histAfter [32]byte, bases [2]uint64) error {
	err := as.applyArea(s)
	if err == nil && hitFault == "area" {
		err = errors.New("injected fault (area)")
	}
	if err != nil {
		return as.abandon(err)
	}
	for _, a := range s.area {
		as.p.texts.areaHit.Add(uint64(len(a.b)))
	}
	for _, t := range s.texts {
		if v := as.findView(t.lo); v != nil && v.lo == t.lo && v.hi == t.hi && v.priv != nil &&
			(v.priv.id == t.id || t.fix != nil && v.priv.srcID == t.id && v.priv.srcDelta == t.delta) {
			continue // the same section already (or the same relocated copy of it)
		}
		err := as.replaceText(t)
		if err == nil && hitFault == "text" {
			err = errors.New("injected fault (text)")
		}
		if err != nil {
			return as.abandon(err)
		}
	}
	as.nsites, as.vcur, as.fcur, as.ftop, as.gcur, as.pins = s.nsites, s.vcur, s.fcur, s.ftop, s.gcur, s.pins
	for m, keys := range s.gone {
		for _, k := range keys {
			switch m {
			case mSite:
				delete(as.siteCache, k)
			case mRestart:
				delete(as.restartAt, k)
			case mUD2:
				delete(as.ud2Sites, k)
			case mTailExact:
				delete(as.tailExact, k)
			case mFSUD2:
				delete(as.fsUD2, k)
			case mFSSplit:
				delete(as.fsSplit, k)
			case mTails:
				delete(as.tails, k)
			case mHeads:
				delete(as.heads, k)
			case mTextData:
				delete(as.textData, k)
			case mFSWhy:
				delete(as.fsWhy, k)
			case mEdges:
				delete(as.edges, k)
			}
		}
	}
	if len(s.goneFS) > 0 {
		fsc := as.fsCacheMap()
		for _, k := range s.goneFS {
			delete(fsc, k)
		}
	}
	maps.Copy(as.siteCache, s.siteCache)
	maps.Copy(as.restartAt, s.restartAt)
	maps.Copy(as.ud2Sites, s.ud2Sites)
	maps.Copy(as.tailExact, s.tailExact)
	if len(s.fsCache) > 0 {
		as.fsPending = append(as.fsPending, fsPend{s.fsCache, [2]uint64{}})
		if !fsCacheLazy {
			as.fsCacheMap()
		}
	}
	maps.Copy(as.fsUD2, s.fsUD2)
	maps.Copy(as.fsSplit, s.fsSplit)
	maps.Copy(as.tails, s.tails)
	maps.Copy(as.heads, s.heads)
	maps.Copy(as.textData, s.textData)
	maps.Copy(as.fsWhy, s.fsWhy)
	maps.Copy(as.edges, s.edges)
	if len(s.fsVen) > 0 {
		// Both sorted by address (endJournal sorts the delta's): merge.
		m := make([]*fsVenInfo, 0, len(as.fsVen)+len(s.fsVen))
		i := 0
		for _, vi := range s.fsVen {
			for i < len(as.fsVen) && as.fsVen[i].lo <= vi.lo {
				m = append(m, as.fsVen[i])
				i++
			}
			m = append(m, vi)
		}
		as.fsVen = append(m, as.fsVen[i:]...)
	}
	if len(s.goneRel) > 0 {
		gone := setOf(s.goneRel)
		as.relAt = slices.DeleteFunc(as.relAt, func(r relRec) bool { return gone[r.at] })
	}
	as.relAt = append(as.relAt, s.relAt...)
	if len(s.goneShared) > 0 {
		gone := setOf(s.goneShared)
		as.shared = slices.DeleteFunc(as.shared, func(r sharedRec) bool { return gone[r.w0] })
	}
	as.shared = append(as.shared, s.shared...)
	as.holdVeneers(s.shared)
	as.hist, as.bases, as.histNew = histAfter, bases, false
	if histTrace {
		log.Printf("histtrace as=%p take -> %x", as, histAfter[:8])
	}
	return nil
}

func setOf(l []uint64) map[uint64]bool {
	m := make(map[uint64]bool, len(l))
	for _, k := range l {
		m[k] = true
	}
	return m
}

// abandon ends as after a failure that left its stub area or text out of step
// with its patch state, and returns err. The caller holds as.mu.
func (as *addressSpace) abandon(err error) error {
	debugf("text cache: applying a patch failed (%v): the address space is ended", err)
	as.histOK = false
	as.markDead()
	pTerminateProcess.Call(as.h, 1)
	return err
}

// fullState is the whole patch state, for deltaCheck.
type fullState struct {
	s     *patchSnap
	area  map[uint64][]byte  // the used stub area, by range start
	views map[[3]uint64]bool // the text views (lo, hi, section id)
}

func (as *addressSpace) fullState() *fullState {
	f := &fullState{s: &patchSnap{
		siteCache: maps.Clone(as.siteCache), restartAt: maps.Clone(as.restartAt), ud2Sites: maps.Clone(as.ud2Sites),
		tailExact: maps.Clone(as.tailExact), fsCache: maps.Clone(as.fsCacheMap()), fsUD2: maps.Clone(as.fsUD2), fsSplit: maps.Clone(as.fsSplit),
		tails: maps.Clone(as.tails), heads: maps.Clone(as.heads), fsWhy: maps.Clone(as.fsWhy), edges: maps.Clone(as.edges),
		textData: maps.Clone(as.textData), absAt: slices.Clone(as.absAt), relAt: slices.Clone(as.relAt), shared: slices.Clone(as.shared),
		fsVen: slices.Clone(as.fsVen),
	}, area: map[uint64][]byte{}, views: map[[3]uint64]bool{}}
	for _, v := range as.views {
		if v.isText() {
			f.views[[3]uint64{v.lo, v.hi, v.priv.id}] = true
		}
	}
	// The whole stub area and the committed big area: a patch may allocate space
	// it does not write (a slot it then gives up), which holds what was there.
	f.area[stubasm.AreaLo] = as.fsGet(stubasm.AreaLo, int(stubasm.AreaHi-stubasm.AreaLo))
	for _, sh := range as.shared { // (the overflow of the shared veneers: only what as holds)
		if inOverflow(sh.va, sh.vlen) {
			f.area[sh.va] = as.fsGet(sh.va, int(sh.vlen))
		}
	}
	if as.fbigView != nil {
		if as.gcommit > stubasm.FSBig {
			f.area[stubasm.FSBig] = as.fsGet(stubasm.FSBig, int(as.gcommit-stubasm.FSBig))
		}
	}
	return f
}

// checkedArea is the used area that checkDelta compares, as far as it is
// committed: without the pinned slots (committed slot by slot, fsPinCommit) and the
// big area past gcommit (tests set the cursors).
func (as *addressSpace) checkedArea() []rng {
	var out []rng
	for _, r := range as.areaUsed() {
		if r.lo >= stubasm.FSBig {
			if r.lo >= stubasm.FSPin {
				continue
			}
			r.hi = min(r.hi, as.gcommit)
		}
		if r.hi > r.lo {
			out = append(out, r)
		}
	}
	return out
}

// checkDelta reports how d differs from what the state of as differs from b.
func (as *addressSpace) checkDelta(b *fullState, d *patchSnap) string {
	diffMap := func(name string, before, now, set reflect.Value, gone func(reflect.Value) bool) string {
		for _, k := range now.MapKeys() {
			v, w := now.MapIndex(k), before.MapIndex(k)
			if w.IsValid() && reflect.DeepEqual(v.Interface(), w.Interface()) {
				continue
			}
			if x := set.MapIndex(k); !x.IsValid() || !reflect.DeepEqual(x.Interface(), v.Interface()) {
				return fmt.Sprintf("%s[%v] set to %v, not in the delta", name, k, v)
			}
		}
		for _, k := range before.MapKeys() {
			if !now.MapIndex(k).IsValid() && !gone(k) {
				return fmt.Sprintf("%s[%v] deleted, not in the delta", name, k)
			}
		}
		return ""
	}
	gone := func(m int) func(reflect.Value) bool {
		return func(k reflect.Value) bool { return slices.Contains(d.gone[m], k.Uint()) }
	}
	for _, c := range []struct {
		name             string
		m                int
		before, now, set any
	}{
		{"siteCache", mSite, b.s.siteCache, as.siteCache, d.siteCache},
		{"restartAt", mRestart, b.s.restartAt, as.restartAt, d.restartAt},
		{"ud2Sites", mUD2, b.s.ud2Sites, as.ud2Sites, d.ud2Sites},
		{"tailExact", mTailExact, b.s.tailExact, as.tailExact, d.tailExact},
		{"fsUD2", mFSUD2, b.s.fsUD2, as.fsUD2, d.fsUD2},
		{"fsSplit", mFSSplit, b.s.fsSplit, as.fsSplit, d.fsSplit},
		{"tails", mTails, b.s.tails, as.tails, d.tails},
		{"heads", mHeads, b.s.heads, as.heads, d.heads},
		{"textData", mTextData, b.s.textData, as.textData, d.textData},
		{"fsWhy", mFSWhy, b.s.fsWhy, as.fsWhy, d.fsWhy},
		{"edges", mEdges, b.s.edges, as.edges, d.edges},
	} {
		if why := diffMap(c.name, reflect.ValueOf(c.before), reflect.ValueOf(c.now), reflect.ValueOf(c.set), gone(c.m)); why != "" {
			return why
		}
	}
	if why := diffMap("fsCache", reflect.ValueOf(b.s.fsCache), reflect.ValueOf(as.fsCache), reflect.ValueOf(d.fsCache),
		func(k reflect.Value) bool { return slices.Contains(d.goneFS, k.Interface().(fsKey)) }); why != "" {
		return why
	}
	// The lists: the state before, less what the delta removes, plus what it adds.
	rel := slices.DeleteFunc(slices.Clone(b.s.relAt), func(r relRec) bool { return slices.Contains(d.goneRel, r.at) })
	if !slices.Equal(append(rel, d.relAt...), as.relAt) {
		return "relAt differs"
	}
	sh := slices.DeleteFunc(slices.Clone(b.s.shared), func(r sharedRec) bool { return slices.Contains(d.goneShared, r.w0) })
	sh = append(sh, d.shared...)
	if len(sh) != len(as.shared) {
		return "shared differs"
	}
	for i := range sh {
		x, y := sh[i], as.shared[i]
		if x.va != y.va || x.w0 != y.w0 || x.vlen != y.vlen || x.post != y.post || x.slot != y.slot || x.v != y.v || !bytes.Equal(x.window, y.window) {
			return fmt.Sprintf("shared veneer %d differs: %+v, want %+v", i, y, x)
		}
	}
	// The %fs veneers: the state before and the delta's, merged by address.
	want := slices.Clone(b.s.fsVen)
	for _, vi := range d.fsVen {
		i := sort.Search(len(want), func(i int) bool { return want[i].lo > vi.lo })
		want = slices.Insert(want, i, vi)
	}
	if len(want) != len(as.fsVen) {
		return "fsVen differs"
	}
	for i := range want {
		if x, y := want[i], as.fsVen[i]; *x != *y {
			return fmt.Sprintf("%%fs veneer %d differs: %+v, want %+v", i, *y, *x)
		}
	}
	// The text views: every one that is new is one of the delta.
	inDelta := map[uint64]bool{}
	for _, t := range d.texts {
		inDelta[t.lo] = true
	}
	for _, v := range as.views {
		if v.isText() && !b.views[[3]uint64{v.lo, v.hi, v.priv.id}] && !inDelta[v.lo] {
			return fmt.Sprintf("text view %#x-%#x is new and not in the delta", v.lo, v.hi)
		}
	}
	// The used stub area: every byte that differs from before is in the delta.
	for _, r := range as.checkedArea() {
		now := as.fsGet(r.lo, int(r.hi-r.lo))
		want := make([]byte, len(now))
		known := make([]bool, len(now))
		overlay := func(lo uint64, b []byte) {
			for i := max(lo, r.lo); i < min(lo+uint64(len(b)), r.hi); i++ {
				want[i-r.lo], known[i-r.lo] = b[i-lo], true
			}
		}
		for lo, b := range b.area {
			overlay(lo, b)
		}
		for _, p := range d.area {
			overlay(p.addr, p.b)
		}
		for i := range now {
			if !known[i] && now[i] == 0 {
				continue // (memory committed by the patch and not written)
			}
			if !known[i] || want[i] != now[i] {
				return fmt.Sprintf("stub area byte %#x is %#x, not what the state before and the delta give", r.lo+uint64(i), now[i])
			}
		}
	}
	return ""
}
