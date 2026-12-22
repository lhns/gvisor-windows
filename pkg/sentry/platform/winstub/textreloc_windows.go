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
	"encoding/binary"
	"errors"
	"log"
	"slices"
	"unsafe"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// Relocating a cached patch state (ADR 0024, docs/results/1t-pie-cache.md).
//
// A PIE executable and the mmap area (interpreter, libraries, vDSO) land at random
// addresses in every exec, each region as a whole. The patch state of a history
// made at other region bases is the same up to these places, which patching records
// as it writes them:
//   - absAt: 8-byte guest addresses in the stub area (the return address in a trap
//     table entry, the end of a window in a veneer, the target of a relocated
//     rip-relative load), moved by the delta of the region of the code they belong to;
//   - relAt: jmp rel32 from text to the stub area (only text within 2 GiB of it, the
//     low region, uses them); the text is then mapped as a fixed-up copy;
//   - shared: veneers a syscall returns into, which live at an address the platform
//     assigns per site address (sharedVeneer): moved to the address of the new site;
//   - every map keyed by or holding a text address.
//
// Everything else (slot numbers, veneer addresses, the cursors) is the same. It
// holds only if patching made the same choices at the new places: every piece of the
// low region must be within reach of the stub area (5-byte jumps) and every piece of
// the high region out of it (7-byte jumps), before and after; otherwise the piece is
// patched as usual.
//
// The relocation is applied in one pass (relocApply): the moved keys go straight
// into the maps of the address space and the address fields are fixed in its stub
// area, so no moved copy of the delta (a library carries thousands of %fs veneer
// records) is built. relocSnap, which builds that copy, remains for the check
// (deltaCheck verifies relocApply against it) and the tests.

// bigText is the size from which the counters count a piece as large (relocating
// once copied the whole state, so only large pieces were relocated; results 3g).
const bigText = 64 << 10

// absRec is an 8-byte field at at in the stub area that holds a guest address of
// the code in region.
type absRec struct {
	at     uint64
	region int
}

// relRec is a jmp rel32 whose field is at at in the text, to target in the stub area.
type relRec struct{ at, target uint64 }

// sharedRec is a shared veneer (patchReloc): at va, vlen bytes, for the window w0
// with the original bytes window; post is the field holding its own continuation
// address, slot the trap table pointer to it (0: the text jumps with rel32), v its
// entry in the platform's registry (veneers_windows.go).
type sharedRec struct {
	w0, va, vlen, post, slot uint64
	window                   []byte
	v                        *sharedVen
}

// relFix sets the rel32 at section offset off to v.
type relFix struct {
	off uint64
	v   int32
}

const relocMargin = 1 << 22

// nearAll reports whether every address in [lo,hi) reaches the whole stub area
// (low area and the big %fs veneer area) with a rel32, with a margin.
func nearAll(lo, hi uint64) bool {
	return lo >= stubasm.GuestMin && hi <= stubasm.AreaLo+(1<<31)-relocMargin
}

// farAll reports whether no address in [lo,hi) reaches any of the stub area.
func farAll(lo, hi uint64) bool {
	return lo >= stubasm.FSBig+stubasm.FSBigSize+(1<<31)+relocMargin && hi <= stubasm.GuestMax
}

func isStub(a uint64) bool {
	return a >= stubasm.AreaLo && a < stubasm.AreaHi || a >= stubasm.FSBig && a < stubasm.FSBig+stubasm.FSBigSize ||
		a >= stubasm.VeneersShared2 && a < stubasm.VeneersShared2+stubasm.VeneersShared2Size
}

// relocSnap returns the delta s moved by d (per region), or nil and why not. The
// caller holds as.mu; nothing of as changes but the shared veneers it holds (those of
// the new sites, which applying the result needs).
func (as *addressSpace) relocSnap(s *patchSnap, d [2]uint64) (n *patchSnap, why string) {
	if s.inPlace {
		return nil, "text patched again in place"
	}
	for _, t := range s.texts {
		r := regionOf(t.lo)
		if d[r] == 0 {
			continue
		}
		ok := false
		if r == 0 {
			ok = nearAll(t.lo, t.hi) && nearAll(t.lo+d[r], t.hi+d[r])
		} else {
			ok = farAll(t.lo, t.hi) && farAll(t.lo+d[r], t.hi+d[r])
		}
		if !ok {
			return nil, "reach of the stub area differs"
		}
	}
	// Shared veneers move to the address the platform has for the new site.
	type move struct{ lo, hi, to uint64 }
	var moves []move
	var held []*sharedVen // (given up again if the relocation is refused)
	defer func() {
		if n == nil {
			for _, v := range held {
				as.unholdVeneer(v)
			}
		}
	}()
	shared := slices.Clone(s.shared)
	for i, sh := range shared {
		dd := d[regionOf(sh.w0)]
		if dd == 0 {
			continue
		}
		v, isNew := as.sharedVeneerHeld(sh.w0+dd, sh.window, sh.vlen)
		if v == nil {
			return nil, "shared veneer area full"
		}
		if isNew {
			held = append(held, v)
		}
		moves = append(moves, move{sh.va, sh.va + sh.vlen, v.va})
		shared[i].w0, shared[i].va, shared[i].v = sh.w0+dd, v.va, v
	}
	// (A delta of libc moves hundreds of veneers and maps thousands of stub
	// addresses: search the moves, which never overlap.)
	slices.SortStableFunc(moves, func(x, y move) int { return cmpU64(x.lo, y.lo) })
	ra := func(a uint64) uint64 {
		if isStub(a) {
			i, _ := slices.BinarySearchFunc(moves, a+1, func(m move, t uint64) int { return cmpU64(m.lo, t) })
			if i > 0 && a < moves[i-1].hi {
				m := moves[i-1]
				return a - m.lo + m.to
			}
			return a
		}
		return a + d[regionOf(a)]
	}
	for i := range shared {
		shared[i].post = ra(shared[i].post)
	}

	n = &patchSnap{
		nsites: s.nsites, vcur: s.vcur, fcur: s.fcur, ftop: s.ftop, gcur: s.gcur, gcommit: s.gcommit, pins: s.pins,
		siteCache: make(map[uint64]siteInfo, len(s.siteCache)), restartAt: make(map[uint64]uint64, len(s.restartAt)),
		ud2Sites: rekey(s.ud2Sites, ra), tailExact: rekey(s.tailExact, ra), fsCache: make(map[fsKey]uint64, len(s.fsCache)),
		fsUD2: rekey(s.fsUD2, ra), fsSplit: rekey(s.fsSplit, ra), tails: rekey(s.tails, ra), heads: rekey(s.heads, ra),
		fsWhy: rekey(s.fsWhy, ra), edges: rekey(s.edges, ra), textData: rekey(s.textData, ra), shared: shared, inPlace: s.inPlace,
	}
	for m, keys := range s.gone {
		for _, k := range keys {
			n.gone[m] = append(n.gone[m], ra(k))
		}
	}
	for _, k := range s.goneFS {
		n.goneFS = append(n.goneFS, fsKey{ra(k.addr), k.h})
	}
	for _, a := range s.goneRel {
		n.goneRel = append(n.goneRel, ra(a))
	}
	for _, w := range s.goneShared {
		n.goneShared = append(n.goneShared, w+d[regionOf(w)])
	}
	for k, v := range s.siteCache {
		n.siteCache[ra(k)] = v
	}
	for k, v := range s.restartAt {
		n.restartAt[ra(k)] = ra(v)
	}
	for k, v := range s.fsCache {
		n.fsCache[fsKey{ra(k.addr), k.h}] = v
	}
	n.fsVen = make([]*fsVenInfo, len(s.fsVen))
	for i, vi := range s.fsVen {
		c := *vi
		c.w0 = ra(c.w0)
		n.fsVen[i] = &c
	}
	n.absAt = make([]absRec, len(s.absAt))
	for i, a := range s.absAt {
		n.absAt[i] = absRec{ra(a.at), a.region}
	}
	n.relAt = make([]relRec, len(s.relAt))
	for i, r := range s.relAt {
		n.relAt[i] = relRec{ra(r.at), ra(r.target)}
	}

	// The stub area: guest addresses first (at the old places), then the moved
	// shared veneers (one piece each, endJournal) with their own address and the
	// pointers to them.
	n.area = make([]areaPiece, len(s.area))
	for i, a := range s.area {
		n.area[i] = areaPiece{a.addr, slices.Clone(a.b)}
	}
	// The pieces by their address before any moves (endJournal sorts them).
	byAddr := slices.Clone(n.area)
	field := func(at uint64, size int) []byte {
		i, _ := slices.BinarySearchFunc(byAddr, at+1, func(p areaPiece, t uint64) int { return cmpU64(p.addr, t) })
		if i > 0 {
			if a := byAddr[i-1]; at+uint64(size) <= a.addr+uint64(len(a.b)) {
				return a.b[at-a.addr : at-a.addr+uint64(size)]
			}
		}
		return nil
	}
	for _, a := range s.absAt {
		if dd := d[a.region]; dd != 0 {
			b := field(a.at, 8)
			if b == nil {
				return nil, "guest address outside the stub area kept"
			}
			binary.LittleEndian.PutUint64(b, binary.LittleEndian.Uint64(b)+dd)
		}
	}
	// A moved veneer may land where another one of the state was (two sites with
	// the same bytes the region's delta apart): find every piece before moving any.
	type pieceKey struct{ addr, n uint64 }
	pieces := map[pieceKey][]int{}
	for j, a := range n.area {
		k := pieceKey{a.addr, uint64(len(a.b))}
		pieces[k] = append(pieces[k], j)
	}
	idx := make([]int, len(s.shared))
	for i, sh := range s.shared {
		idx[i] = -1
		if d[regionOf(sh.w0)] == 0 {
			continue
		}
		k := pieceKey{sh.va, sh.vlen}
		if l := pieces[k]; len(l) > 0 {
			idx[i], pieces[k] = l[0], l[1:]
		} else {
			return nil, "shared veneer outside the stub area kept"
		}
	}
	for i, j := range idx {
		if j >= 0 {
			n.area[j].addr = shared[i].va
		}
	}
	for i, sh := range s.shared {
		if idx[i] < 0 {
			continue
		}
		to, a := shared[i].va, n.area[idx[i]]
		b := a.b[shared[i].post-to : shared[i].post-to+8]
		binary.LittleEndian.PutUint64(b, binary.LittleEndian.Uint64(b)-sh.va+to)
		if sh.slot != 0 {
			b := field(sh.slot, 8)
			if b == nil {
				return nil, "trap table outside the stub area kept"
			}
			binary.LittleEndian.PutUint64(b, to)
		}
	}

	// The text: moved views, and the rel32 fields set again in a copy: those of the
	// delta and, for a piece already mapped here that the patch wrote again
	// (reseam), those of as. (A new piece has no records in as: its range was
	// unmapped, purgeSites.)
	var gone map[uint64]bool
	n.texts = make([]textView, len(s.texts))
	for i, t := range s.texts {
		dd := d[regionOf(t.lo)]
		t.lo, t.hi = t.lo+dd, t.hi+dd
		if dd != 0 {
			t.delta = dd
			rels := n.relAt
			if v := as.findView(t.lo); v != nil && v.isText() || as.findView(t.hi-1) != nil {
				if gone == nil {
					gone = setOf(n.goneRel)
				}
				rels = slices.Clone(n.relAt)
				for _, r := range as.relAt {
					if !gone[r.at] {
						rels = append(rels, r)
					}
				}
			}
			for _, r := range rels {
				if r.at >= t.lo && r.at+4 <= t.hi {
					v := int64(r.target) - int64(r.at+4)
					if v != int64(int32(v)) {
						return nil, "rel32 out of reach"
					}
					t.fix = append(t.fix, relFix{t.off + r.at - t.lo, int32(v)})
				}
			}
			if t.fix == nil {
				t.delta = 0 // (the same bytes: the section itself)
			}
		}
		n.texts[i] = t
	}
	return n, ""
}

// fsRaw returns the n bytes of the stub area (or the big area) at va, for a change
// in place that no journal records (relocApply runs with no journal).
func (as *addressSpace) fsRaw(va uint64, n int) []byte {
	if as.fbigView != nil && va >= stubasm.FSBig && va+uint64(n) <= as.gcommit {
		return unsafe.Slice((*byte)(unsafe.Add(as.fbigView, va-stubasm.FSBig)), n)
	}
	if va >= stubasm.AreaLo && va+uint64(n) <= stubasm.AreaHi || inOverflow(va, uint64(n)) {
		if !as.areaCommit(va, uint64(n)) {
			return nil // (out of host commit: refused like a field outside the views)
		}
		return unsafe.Slice((*byte)(as.areaPtr(va)), n)
	}
	return nil // (outside the views: a broken invariant, refused, never a stray write)
}

// moveInto sets dst[ra(k)] = v for every entry of src.
func moveInto[V any](dst, src map[uint64]V, ra func(uint64) uint64) {
	for k, v := range src {
		dst[ra(k)] = v
	}
}

// relocApply does what relocSnap(s, d) followed by applyDelta of the result does,
// without building the moved copy of s: the maps of as get the moved keys directly
// and the address fields are fixed in the stub area after the pieces are written.
// Every check that can refuse (the reasons of relocSnap) comes before anything of
// as changes (but the shared veneers it holds, given up again on a refusal); a
// refusal returns why, and the caller patches the text as usual. applied is
// true once the checks passed, err apart (as is then abandoned, as in applyDelta).
// The caller holds as.mu.
func (as *addressSpace) relocApply(s *patchSnap, d [2]uint64, histAfter [32]byte, bases [2]uint64) (applied bool, why string, err error) {
	var t0, t1, t2, t3 int64
	if profkeys.On {
		t0 = qpc()
		defer func() {
			if applied && err == nil {
				t4 := qpc()
				profkeys.Count("winstub text reloc part: checks and moved records", t1-t0)
				profkeys.Count("winstub text reloc part: stub area and guest addresses", t2-t1)
				profkeys.Count("winstub text reloc part: text views", t3-t2)
				profkeys.Count("winstub text reloc part: maps and lists", t4-t3)
			}
		}()
	}
	if s.inPlace {
		return false, "text patched again in place", nil
	}
	for _, t := range s.texts {
		r := regionOf(t.lo)
		if d[r] == 0 {
			continue
		}
		ok := false
		if r == 0 {
			ok = nearAll(t.lo, t.hi) && nearAll(t.lo+d[r], t.hi+d[r])
		} else {
			ok = farAll(t.lo, t.hi) && farAll(t.lo+d[r], t.hi+d[r])
		}
		if !ok {
			return false, "reach of the stub area differs", nil
		}
	}

	// The checks. Shared veneers move to the address the platform has for the new site.
	type move struct{ lo, hi, to uint64 }
	var moves []move
	var held []*sharedVen // (given up again if the relocation is refused)
	defer func() {
		if why != "" {
			for _, v := range held {
				as.unholdVeneer(v)
			}
		}
	}()
	shared := slices.Clone(s.shared)
	for i, sh := range shared {
		dd := d[regionOf(sh.w0)]
		if dd == 0 {
			continue
		}
		v, isNew := as.sharedVeneerHeld(sh.w0+dd, sh.window, sh.vlen)
		if v == nil {
			return false, "shared veneer area full", nil
		}
		if isNew {
			held = append(held, v)
		}
		moves = append(moves, move{sh.va, sh.va + sh.vlen, v.va})
		shared[i].w0, shared[i].va, shared[i].v = sh.w0+dd, v.va, v
	}
	slices.SortStableFunc(moves, func(x, y move) int { return cmpU64(x.lo, y.lo) })
	ra := func(a uint64) uint64 {
		if isStub(a) {
			i, _ := slices.BinarySearchFunc(moves, a+1, func(m move, t uint64) int { return cmpU64(m.lo, t) })
			if i > 0 && a < moves[i-1].hi {
				m := moves[i-1]
				return a - m.lo + m.to
			}
			return a
		}
		return a + d[regionOf(a)]
	}
	for i := range shared {
		shared[i].post = ra(shared[i].post)
	}

	// relocSnap's check of every absAt field against the pieces is not repeated: the
	// invariant is that a stored delta's absAt fields (and its shared veneers' slots
	// and continuation fields) lie inside its own pieces (endJournal stores no delta
	// otherwise, and a stored delta is never changed: the cache's grow, shrink, wipe
	// and digest mode touch the original bytes and drop whole entries), and that
	// relocation moves each field by the offset of the piece it lies in (newAddr and
	// ra come from the same moves, one piece per move). fsRaw refuses anything outside
	// the stub views, so a broken invariant abandons the patch instead of writing
	// elsewhere.
	// A moved veneer may land where another one of the state was (two sites with
	// the same bytes the region's delta apart): find every piece before moving any.
	type pieceKey struct{ addr, n uint64 }
	pieces := map[pieceKey][]int{}
	for j, a := range s.area {
		k := pieceKey{a.addr, uint64(len(a.b))}
		pieces[k] = append(pieces[k], j)
	}
	idx := make([]int, len(s.shared))
	newAddr := make([]uint64, len(s.area)) // where each piece is written
	for j, a := range s.area {
		newAddr[j] = a.addr
	}
	for i, sh := range s.shared {
		idx[i] = -1
		if d[regionOf(sh.w0)] == 0 {
			continue
		}
		k := pieceKey{sh.va, sh.vlen}
		if l := pieces[k]; len(l) > 0 {
			idx[i], pieces[k] = l[0], l[1:]
		} else {
			return false, "shared veneer outside the stub area kept", nil
		}
	}
	for i, j := range idx {
		if j >= 0 {
			newAddr[j] = shared[i].va
		}
	}

	// The text: moved views, and the rel32 fields set again in a copy (see relocSnap).
	relAt := make([]relRec, len(s.relAt))
	for i, r := range s.relAt {
		relAt[i] = relRec{ra(r.at), ra(r.target)}
	}
	goneRel := make([]uint64, len(s.goneRel))
	for i, a := range s.goneRel {
		goneRel[i] = ra(a)
	}
	var gone map[uint64]bool
	texts := make([]textView, len(s.texts))
	for i, t := range s.texts {
		dd := d[regionOf(t.lo)]
		t.lo, t.hi = t.lo+dd, t.hi+dd
		if dd != 0 {
			t.delta = dd
			rels := relAt
			if v := as.findView(t.lo); v != nil && v.isText() || as.findView(t.hi-1) != nil {
				if gone == nil {
					gone = setOf(goneRel)
				}
				rels = slices.Clone(relAt)
				for _, r := range as.relAt {
					if !gone[r.at] {
						rels = append(rels, r)
					}
				}
			}
			for _, r := range rels {
				if r.at >= t.lo && r.at+4 <= t.hi {
					v := int64(r.target) - int64(r.at+4)
					if v != int64(int32(v)) {
						return false, "rel32 out of reach", nil
					}
					t.fix = append(t.fix, relFix{t.off + r.at - t.lo, int32(v)})
				}
			}
			if t.fix == nil {
				t.delta = 0 // (the same bytes: the section itself)
			}
		}
		texts[i] = t
	}

	// The effects (as applyDelta). The stub area: the pieces as they were made, the
	// moved veneers at their new addresses, then the guest addresses moved in place
	// (and the shared veneers' own addresses and the pointers to them).
	if profkeys.On {
		t1 = qpc()
	}
	moved := make([]areaPiece, len(s.area))
	for j, a := range s.area {
		moved[j] = areaPiece{newAddr[j], a.b}
	}
	err = as.applyArea(&patchSnap{gcommit: s.gcommit, area: moved})
	if err == nil {
	fields:
		for _, a := range s.absAt {
			if dd := d[a.region]; dd != 0 {
				b := as.fsRaw(ra(a.at), 8)
				if b == nil {
					err = errors.New("an address field outside the stub area")
					break fields
				}
				binary.LittleEndian.PutUint64(b, binary.LittleEndian.Uint64(b)+dd)
			}
		}
		for i, sh := range s.shared {
			if err != nil || idx[i] < 0 {
				continue
			}
			to := shared[i].va
			b := as.fsRaw(shared[i].post, 8)
			var slot []byte
			if sh.slot != 0 {
				slot = as.fsRaw(ra(sh.slot), 8)
			}
			if b == nil || sh.slot != 0 && slot == nil {
				err = errors.New("a shared veneer's field outside the stub area")
				continue
			}
			binary.LittleEndian.PutUint64(b, binary.LittleEndian.Uint64(b)-sh.va+to)
			if slot != nil {
				binary.LittleEndian.PutUint64(slot, to)
			}
		}
		if hitFault == "area" {
			err = errors.New("injected fault (area)")
		}
	}
	if err != nil {
		return true, "", as.abandon(err)
	}
	for _, a := range moved {
		as.p.texts.areaHit.Add(uint64(len(a.b)))
	}
	if profkeys.On {
		t2 = qpc()
	}
	for _, t := range texts {
		if v := as.findView(t.lo); v != nil && v.lo == t.lo && v.hi == t.hi && v.priv != nil &&
			(v.priv.id == t.id || t.fix != nil && v.priv.srcID == t.id && v.priv.srcDelta == t.delta) {
			continue // the same section already (or the same relocated copy of it)
		}
		err := as.replaceText(t)
		if err == nil && hitFault == "text" {
			err = errors.New("injected fault (text)")
		}
		if err != nil {
			return true, "", as.abandon(err)
		}
	}
	if profkeys.On {
		t3 = qpc()
	}
	as.nsites, as.vcur, as.fcur, as.ftop, as.gcur, as.pins = s.nsites, s.vcur, s.fcur, s.ftop, s.gcur, s.pins
	for m, keys := range s.gone {
		for _, k := range keys {
			k = ra(k)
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
			delete(fsc, fsKey{ra(k.addr), k.h})
		}
	}
	var m0, m1, m2 int64
	if profkeys.On {
		m0 = qpc()
	}
	moveInto(as.siteCache, s.siteCache, ra)
	for k, v := range s.restartAt {
		as.restartAt[ra(k)] = ra(v)
	}
	moveInto(as.ud2Sites, s.ud2Sites, ra)
	moveInto(as.tailExact, s.tailExact, ra)
	if profkeys.On {
		m1 = qpc()
		profkeys.Count("winstub text reloc maps: siteCache restartAt ud2Sites tailExact", m1-m0)
	}
	if len(s.fsCache) > 0 {
		as.fsPending = append(as.fsPending, fsPend{s.fsCache, d})
		if !fsCacheLazy {
			as.fsCacheMap()
		}
	}
	if profkeys.On {
		m2 = qpc()
		profkeys.Count("winstub text reloc maps: fsCache", m2-m1)
	}
	moveInto(as.fsUD2, s.fsUD2, ra)
	moveInto(as.fsSplit, s.fsSplit, ra)
	moveInto(as.tails, s.tails, ra)
	moveInto(as.heads, s.heads, ra)
	moveInto(as.textData, s.textData, ra)
	moveInto(as.fsWhy, s.fsWhy, ra)
	moveInto(as.edges, s.edges, ra)
	if profkeys.On {
		m1 = qpc()
		profkeys.Count("winstub text reloc maps: fsUD2 fsSplit tails heads textData fsWhy edges", m1-m2)
	}
	if len(s.fsVen) > 0 {
		// Both sorted by address (only w0 moves, not lo): merge.
		m := make([]*fsVenInfo, 0, len(as.fsVen)+len(s.fsVen))
		i := 0
		for _, vi := range s.fsVen {
			for i < len(as.fsVen) && as.fsVen[i].lo <= vi.lo {
				m = append(m, as.fsVen[i])
				i++
			}
			c := *vi
			c.w0 = ra(c.w0)
			m = append(m, &c)
		}
		as.fsVen = append(m, as.fsVen[i:]...)
	}
	if profkeys.On {
		profkeys.Count("winstub text reloc maps: fsVen", qpc()-m1)
	}
	if len(goneRel) > 0 {
		g := setOf(goneRel)
		as.relAt = slices.DeleteFunc(as.relAt, func(r relRec) bool { return g[r.at] })
	}
	as.relAt = append(as.relAt, relAt...)
	if len(s.goneShared) > 0 {
		g := make(map[uint64]bool, len(s.goneShared))
		for _, w := range s.goneShared {
			g[w+d[regionOf(w)]] = true
		}
		as.shared = slices.DeleteFunc(as.shared, func(r sharedRec) bool { return g[r.w0] })
	}
	as.shared = append(as.shared, shared...)
	as.holdVeneers(shared)
	as.hist, as.bases, as.histNew = histAfter, bases, false
	if histTrace {
		log.Printf("histtrace as=%p take -> %x", as, histAfter[:8])
	}
	return true, "", nil
}

func rekey[V any](m map[uint64]V, ra func(uint64) uint64) map[uint64]V {
	if m == nil {
		return nil
	}
	n := make(map[uint64]V, len(m))
	for k, v := range m {
		n[ra(k)] = v
	}
	return n
}

// fixedCopy returns a private copy of the section of t with t.fix applied.
func fixedCopy(t textView) (*privSection, error) {
	h, err := call(pCreateMapping, ^uintptr(0), 0, pageExecRW, uintptr(t.size>>32), uintptr(t.size&0xFFFFFFFF), 0)
	if err != nil {
		return nil, err
	}
	dst, err := call(pMapViewOfFile, h, fileMapWrite, 0, 0, 0)
	if err != nil {
		pCloseHandle.Call(h)
		return nil, err
	}
	defer pUnmapViewOfFile.Call(dst)
	src, err := call(pMapViewOfFile, t.sec, fileMapRead, 0, 0, 0)
	if err != nil {
		pCloseHandle.Call(h)
		return nil, err
	}
	b := unsafe.Slice((*byte)(ptr(dst)), t.size)
	copy(b, unsafe.Slice((*byte)(ptr(src)), t.size))
	pUnmapViewOfFile.Call(src)
	for _, f := range t.fix {
		binary.LittleEndian.PutUint32(b[f.off:], uint32(f.v))
	}
	pages := map[uint64]bool{}
	for _, f := range t.fix {
		pages[f.off>>12], pages[(f.off+3)>>12] = true, true
	}
	return &privSection{h: h, refs: 1, size: t.size, id: privIDs.Add(1), srcID: t.id, srcDelta: t.delta, kind: privReloc, fixPages: len(pages)}, nil
}

// fsCacheLazy defers inserting a reused delta's fsCache entries until something
// reads them (=0: insert at once, to compare).
var fsCacheLazy = envOn("WINSTUB_FSCACHE_LAZY", true)

// fsPend is a stored delta's fsCache map waiting to be inserted into as.fsCache, every
// key's addr moved by d[regionOf(addr)] (all zero when the delta is applied in place).
// The keys are text addresses, which relocation moves by exactly that (not stub addresses).
type fsPend struct {
	m map[fsKey]uint64
	d [2]uint64
}

// fsCacheMap returns as.fsCache with the pending maps inserted, in order. Every reader
// and deleter of as.fsCache goes through it. The caller holds as.mu.
func (as *addressSpace) fsCacheMap() map[fsKey]uint64 {
	if len(as.fsPending) == 0 {
		return as.fsCache
	}
	var t0 int64
	if profkeys.On {
		t0 = qpc()
	}
	for _, p := range as.fsPending {
		for k, v := range p.m {
			as.fsCache[fsKey{k.addr + p.d[regionOf(k.addr)], k.h}] = v
		}
	}
	as.fsPending = nil
	if profkeys.On {
		profkeys.Count("winstub fs cache: pending filled", qpc()-t0)
	}
	return as.fsCache
}
