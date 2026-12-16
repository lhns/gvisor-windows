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
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// Patched text is reused across address spaces (docs/results/1r-platform-speed.md).
//
// Patching a piece of text depends on more than its bytes: it allocates trap-table
// slots and veneers in the address space's stub area and records restart addresses,
// unpatched sites and the bytes at piece boundaries, and it may patch the start of the
// piece above again (reseam). All of that is the patch state of the address space,
// and it is a deterministic function of the text operations done in it so far: the
// pieces mapped (address and bytes) and the unmaps that touched text. as.hist is a
// hash of that history.
//
// So the result of a patch is cached under (history before, address range), with the
// original bytes for an exact comparison and what the patch changed in the patch
// state (ADR 0034), including the sections that hold the patched text. A later
// address space with the same history that maps the same bytes at the same range
// applies that change and maps the sections instead of copying, scanning and
// patching again. Sections are shared read-only; a later in-place patch (reseam,
// fixHead) copies one first (ownPriv).
//
// Addresses in the history are relative to the first text mapped in their region
// (below 4 GiB: executables; above: the mmap area with the interpreter, the
// libraries and the vDSO), whose address the entry keeps (bases). A PIE or a dynamic
// program lands elsewhere in every exec, but each region moves as a whole: an entry
// made at other bases is relocated by the difference (textreloc_windows.go, ADR 0024).
//
// Writable and executable memory (a JIT's) is not text: it is never patched and
// leaves no history (ADR 0031).

// textCacheOn can be turned off (WINSTUB_TEXTCACHE=0) to compare.
var textCacheOn = os.Getenv("WINSTUB_TEXTCACHE") != "0"

// textCacheBytes bounds what the cache keeps (original bytes, sections and
// deltas); past it, it starts over. A `podman run` in rewrite-fxsave keeps
// 262 MB, where 128 MB started over about once per run; 384 MB leaves headroom
// for workloads that patch more (docs/results/3zf-run-hotspot.md, 3g-patch-
// cache.md). WINSTUB_TEXTCACHE_MB changes it.
var textCacheBytes = envInt("WINSTUB_TEXTCACHE_MB", 384) << 20

// textHashBytes (WINSTUB_TEXTCACHE_HASH_KB, 0 off; an experiment): entries of
// pieces this large keep the SHA-256 of their original bytes instead of a copy, and
// a lookup compares hashes. It halves what a huge text (ClickHouse's) costs the
// cache, for a hash of the piece at each lookup.
var textHashBytes = envInt("WINSTUB_TEXTCACHE_HASH_KB", 0) << 10

// lazySum hashes a piece once, when an entry needs it.
type lazySum struct {
	done bool
	v    [32]byte
}

func (l *lazySum) of(b []byte) [32]byte {
	if !l.done {
		t0 := qpc()
		l.v, l.done = sha256.Sum256(b), true
		if profkeys.On { // (the ms column; MB hashed: the count of "(MB) hashed")
			profkeys.Count("winstub text cache: SHA-256 of a large text", qpc()-t0)
			profkeys.Count("winstub text cache: SHA-256 of a large text (MB) hashed", int64(len(b)))
		}
	}
	return l.v
}

// same reports whether content (of e.n bytes) is the text e was patched from.
func (e *textEntry) same(content []byte, sum *lazySum) bool {
	if e.orig != nil {
		return bytes.Equal(content, e.orig)
	}
	return sum.of(content) == e.sum
}

// maxSameBytes bounds the entries with the same bytes under one key (made at
// other bases, after a refused relocation).
const maxSameBytes = 4

func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

type textCache struct {
	mu      sync.Mutex
	m       map[textKey][]*textEntry
	bytes   int
	serial  uint64
	hits    atomic.Uint64 // patches taken from the cache (diagnostics, tests)
	relocs  atomic.Uint64 // of them relocated (textreloc_windows.go)
	resets  int           // times the cache started over (diagnostics)
	areaHit atomic.Uint64 // stub-area bytes hits wrote (tests)
}

// TextCacheStats returns the sizes of the patched-text cache (memdump), "" while
// no address space is live.
func TextCacheStats() string {
	var p *Platform
	liveMu.Lock()
	for as := range live {
		p = as.p
		break
	}
	liveMu.Unlock()
	if p == nil {
		return ""
	}
	c := &p.texts
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, es := range c.m {
		n += len(es)
	}
	return fmt.Sprintf("%d entries, %d MB of %d, %d resets, %d hits (%d relocated)",
		n, c.bytes>>20, textCacheBytes>>20, c.resets, c.hits.Load(), c.relocs.Load())
}

// textKey: the history before, the range relative to the base of its region and
// its data ranges (dataKey, set by the caller of textKeyFor).
type textKey struct {
	hist   [32]byte
	region int
	lo, hi uint64
	data   string
}

// regionOf returns the region of a guest address (see above).
func regionOf(a uint64) int {
	if a < 1<<32 {
		return 0
	}
	return 1
}

// textEntry is one patch of orig after a history: what it changed in the patch
// state (after; textStore keeps no entry without one), made at bases.
type textEntry struct {
	key       textKey
	orig      []byte   // nil if hashed (n, sum)
	n         int      // len of the original bytes
	sum       [32]byte // their SHA-256 if orig is not kept
	after     *patchSnap
	histAfter [32]byte
	bases     [2]uint64 // of the address space that patched, 0 for a region without text
	size      int
	users     int  // address spaces using it now (textLookup to done)
	dropped   bool // out of the cache: the last user releases it
}

// textView is a text view of a delta: the entry holds a handle of its section.
type textView struct {
	lo, hi, off uint64
	sec         uintptr // the entry's own handle
	size        uint64  // of the section
	id          uint64  // privSection.id
	// A relocated view (textreloc_windows.go): mapped as a copy of the section with
	// the rel32 fields at these section offsets set to these values.
	fix   []relFix
	delta uint64
}

// privIDs numbers the private sections, so that two handles of one section are
// known to be the same.
var privIDs atomic.Uint64

type areaPiece struct {
	addr uint64
	b    []byte
}

// patchSnap is what one patch changed in the patch state of an address space
// (textdelta_windows.go): the cursors after it, the map entries it set and the
// keys it deleted (gone), the stub area it wrote, the records it added to the lists
// and removed from them, and the text views it mapped or wrote.
type patchSnap struct {
	nsites                          int
	vcur, fcur, ftop, gcur, gcommit uint64
	pins                            fsPins
	siteCache                       map[uint64]siteInfo
	restartAt                       map[uint64]uint64
	ud2Sites, tailExact             map[uint64]bool
	fsCache                         map[fsKey]uint64
	fsVen                           []*fsVenInfo
	fsUD2, fsSplit, tails, heads    map[uint64][]byte
	textData                        map[uint64]textInfo
	fsWhy                           map[uint64]string
	edges                           map[uint64]edge
	gone                            [nMaps][]uint64
	goneFS                          []fsKey
	area                            []areaPiece
	texts                           []textView
	absAt                           []absRec
	relAt                           []relRec
	shared                          []sharedRec
	goneRel, goneShared             []uint64        // relAt (at) and shared veneers (w0) removed
	inPlace                         bool            // the patch ran fixHead: not relocated
	veneers                         *veneerRegistry // holds the veneers of shared
}

// textKeyFor returns the key of a patch of [lo,hi) now. A range across the two
// regions is not relative to one base, and a patch of a low piece out of rel32
// reach of the stub area or a high piece within it depends on the place (ADR 0024):
// the bases go into the history (pinBases). The caller holds as.mu.
func (as *addressSpace) textKeyFor(lo, hi uint64) textKey {
	r := regionOf(lo)
	base := as.bases[r]
	if base == 0 {
		base = lo // (the first text of the region: textStore sets it)
	}
	if regionOf(hi-1) != r || r == 0 && !nearAll(lo, hi) || r == 1 && !farAll(lo, hi) {
		if profkeys.On {
			// (a pinned history holds absolute addresses: an exec that lands elsewhere misses from here on)
			why := "a piece across the regions"
			if regionOf(hi-1) == r {
				why = [2]string{"a low piece out of rel32 reach of the stub area", "a high piece within rel32 reach of the stub area"}[r]
			}
			profkeys.Count("winstub text history: bases pinned, "+why+sizeClass(lo, hi), 0)
		}
		b := as.bases
		b[r] = base
		as.pinBases(b)
	}
	return textKey{hist: as.hist, region: r, lo: lo - base, hi: hi - base}
}

// pinBases makes the history from now on depend on where the regions are (b): for
// operations that do not move with them.
func (as *addressSpace) pinBases(b [2]uint64) {
	if traceOn {
		Trace("text history: bases %#x %#x pinned", b[0], b[1])
	}
	as.histMix('B', b[0], b[1], 0)
}

// histUnmap records an unmap of [lo,hi) that touched text: each region's part
// relative to its base (a region without a base has no text, and nothing of it is
// in the patch state).
func (as *addressSpace) histUnmap(lo, hi uint64) {
	if traceOn {
		Trace("text history: unmap %#x-%#x (bases %#x %#x)", lo, hi, as.bases[0], as.bases[1])
	}
	for r, rr := range []rng{{lo, min(hi, 1<<32)}, {max(lo, 1<<32), hi}} {
		if rr.lo < rr.hi && as.bases[r] != 0 {
			as.histMix("uU"[r], rr.lo-as.bases[r], rr.hi-as.bases[r], 0)
		}
	}
}

// histMix records a text operation in the history of the address space.
func (as *addressSpace) histMix(op byte, a, b, c uint64) {
	if !as.histOK {
		return
	}
	var buf [32 + 1 + 24]byte
	copy(buf[:], as.hist[:])
	buf[32] = op
	binary.LittleEndian.PutUint64(buf[33:], a)
	binary.LittleEndian.PutUint64(buf[41:], b)
	binary.LittleEndian.PutUint64(buf[49:], c)
	as.hist = sha256.Sum256(buf[:])
}

// textBufs keeps buffers of text read for a lookup whose patch was then taken
// from the cache (*[]byte).
var textBufs sync.Pool

// textLookup returns the cached patch of the text content under k, or nil: of
// the entries with these bytes, one made at bases want if there is one (no
// relocation). The caller holds as.mu.
func (as *addressSpace) textLookup(k textKey, content []byte, want [2]uint64) *textEntry {
	if !textCacheOn || !as.histOK {
		return nil
	}
	c := &as.p.texts
	var sum lazySum
	c.mu.Lock()
	all := c.m[k]
	var es []*textEntry
	for _, e := range all {
		if e.n == len(content) {
			e.users++
			es = append(es, e)
		}
	}
	c.mu.Unlock()
	slices.SortStableFunc(es, func(a, b *textEntry) int { // (those made at want first)
		return cmpBool(b.bases == want, a.bases == want)
	})
	var hit *textEntry
	for _, e := range es {
		if hit == nil && e.same(content, &sum) {
			hit = e
			continue
		}
		c.done(e)
	}
	es = all // (for the counters)
	if hit == nil && profkeys.On {
		switch {
		case as.histNew:
			profkeys.Count("winstub text lookup: miss after a miss of this history", 0)
		case len(es) > 0:
			profkeys.Count("winstub text lookup: root miss, other bytes under the key", 0)
		case as.hist == [32]byte{}:
			profkeys.Count("winstub text lookup: root miss, empty history", 0)
		default:
			profkeys.Count("winstub text lookup: root miss, after a history", 0)
		}
	}
	return hit
}

// done ends the use of an entry textLookup returned.
func (c *textCache) done(e *textEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e.users--; e.users == 0 && e.dropped {
		e.release()
	}
}

// textStore records the patch just made of orig (a copy of the original bytes)
// under k (textKeyFor before the patch) at [lo,hi), with its delta d (nil if it
// could not be described) of size bytes, and moves the history of as past it. The
// caller holds as.mu.
func (as *addressSpace) textStore(k textKey, lo uint64, orig []byte, d *patchSnap, size int) {
	if !textCacheOn || !as.histOK {
		if d != nil {
			d.release()
		}
		return
	}
	bases := as.basesWith(k, lo)
	as.bases = bases
	var sum lazySum
	if textHashBytes > 0 && len(orig) >= textHashBytes {
		sum.of(orig) // (outside the cache's lock: a huge text takes a while)
	}
	c := &as.p.texts
	c.mu.Lock()
	defer c.mu.Unlock()
	c.serial++
	// The serial names these bytes: an address space only takes this entry after
	// comparing them, so equal histories mean equal text.
	as.histMix("tT"[k.region], k.lo, k.hi, c.serial)
	as.histNew = true
	if d == nil {
		return // (nothing to take: the history is this address space's own from here)
	}
	// A refused hit is patched again and would be stored next to the entry it
	// refused, with the same bytes. One made at the same bases would never be
	// taken (the lookup takes the other), and execs at random bases would add one
	// each: keep at most maxSameBytes of them.
	same := 0
	for _, x := range c.m[k] {
		if x.n == len(orig) && x.same(orig, &sum) {
			if x.bases == bases {
				same = maxSameBytes
				break
			}
			same++
		}
	}
	if same >= maxSameBytes {
		d.release()
		if profkeys.On {
			profkeys.Count("winstub text cache: not stored, the same bytes kept already", 0)
		}
		return
	}
	e := &textEntry{key: k, orig: orig, n: len(orig), after: d, histAfter: as.hist, bases: bases, size: len(orig) + size}
	if textHashBytes > 0 && len(orig) >= textHashBytes {
		e.sum, e.orig, e.size = sum.of(orig), nil, size
	}
	if c.bytes > textCacheBytes {
		c.resets++
		if profkeys.On {
			profkeys.Count("winstub text cache: reset (bytes over the bound)", 0)
		}
		for _, es := range c.m {
			for _, x := range es {
				if x.dropped = true; x.users == 0 {
					x.release()
				}
			}
		}
		c.m, c.bytes = nil, 0
	}
	if c.m == nil {
		c.m = map[textKey][]*textEntry{}
	}
	c.m[e.key] = append(c.m[e.key], e)
	c.bytes += e.size
	if profkeys.On { // what an entry holds (bytes in the ms column, as MB)
		area, secs := 0, 0
		for _, p := range d.area {
			area += len(p.b)
		}
		for _, t := range d.texts {
			secs += int(t.size)
		}
		profkeys.Count("winstub text cache stored (MB): original text", int64(len(e.orig)))
		profkeys.Count("winstub text cache stored (MB): stub area", int64(area))
		profkeys.Count("winstub text cache stored (MB): text sections", int64(secs))
		profkeys.Count("winstub text cache stored (MB): all, as counted", int64(e.size))
	}
}

func (e *textEntry) release() { e.after.release() }

func (s *patchSnap) release() {
	for _, t := range s.texts {
		pCloseHandle.Call(t.sec)
	}
	if s.veneers != nil {
		s.veneers.releaseSnap(s.shared)
	}
}

// areaUsed returns the parts of the stub area and the big %fs veneer area that
// patching has written for the current patch state. Of the shared syscall
// veneers, only those of the state: the rest of their area may hold veneers of
// other owners of the stub, and those of unmapped sites, which as keeps.
func (as *addressSpace) areaUsed() []rng {
	r := []rng{
		{stubasm.TrapPtrs, stubasm.TrapPtrs + 8*uint64(as.nsites)},
		{stubasm.TrapCode, stubasm.TrapCode + stubasm.EntrySize*uint64(as.nsites)},
		{stubasm.Veneers, as.vcur},
		{as.ftop, stubasm.VeneersShared}, // %fs overflow
		{stubasm.FSVeneers, as.fcur},
	}
	for _, sh := range as.shared {
		r = append(r, rng{sh.va, sh.va + sh.vlen})
	}
	if as.fbigView != nil {
		r = append(r, rng{stubasm.FSBig, as.gcur})
		r = append(r, as.pins.used()...)
	}
	out := r[:0]
	for _, x := range r {
		if x.hi > x.lo {
			out = append(out, x)
		}
	}
	return out
}

// basesWith returns the bases of as once [lo,hi) (key k) is mapped.
func (as *addressSpace) basesWith(k textKey, lo uint64) [2]uint64 {
	b := as.bases
	if b[k.region] == 0 {
		b[k.region] = lo
	}
	return b
}

// applyArea commits and writes the stub area of s. The caller holds as.mu.
func (as *addressSpace) applyArea(s *patchSnap) error {
	for as.fbigView != nil && as.gcommit < s.gcommit {
		if _, err := windows.VirtualAlloc(uintptr(as.fbigView)+uintptr(as.gcommit-stubasm.FSBig), uintptr(stubasm.FSBigChunk), windows.MEM_COMMIT, windows.PAGE_READWRITE); err != nil {
			return err
		}
		as.gcommit += stubasm.FSBigChunk
	}
	for _, a := range s.area {
		if !as.fsPinCommit(a.addr, a.addr+uint64(len(a.b))) {
			return errors.New("commit of the pinned %fs slots failed")
		}
		as.fsPut(a.addr, a.b) // (the stub area or the big area, by address)
	}
	return nil
}

// replaceText maps the cached text view t, in place of what is mapped there.
func (as *addressSpace) replaceText(t textView) error {
	i := 0
	for i < len(as.views) {
		v := as.views[i]
		if v.lo < t.hi && t.lo < v.hi {
			if v.lo < t.lo || v.hi > t.hi || v.sys {
				return errSealed // (cannot happen: the history says the same views are here)
			}
			call(pUnmapViewOfFile2, as.h, uintptr(v.lo), memPreservePH)
			as.freeInsert(rng{v.lo, v.hi})
			as.views = append(as.views[:i], as.views[i+1:]...)
			as.unrefPriv(v.priv)
			continue
		}
		i++
	}
	var p *privSection
	if t.fix != nil {
		var err error
		if p, err = fixedCopy(t); err != nil {
			return err
		}
	} else {
		p = &privSection{h: dupInto(^uintptr(0), t.sec), refs: 1, size: t.size, shared: true, id: t.id}
	}
	as.privs = append(as.privs, p)
	if err := as.mapView(&view{lo: t.lo, hi: t.hi, sec: p.h, off: t.off, prot: protR | protX, priv: p}); err != nil {
		as.unrefPriv(p)
		return err
	}
	return nil
}

// ownPriv gives the text view v a section of its own if its section is shared with
// the cache, so that it can be patched in place. Every view of the section in as
// moves to the copy. The caller holds as.mu.
func (as *addressSpace) ownPriv(v *view) error {
	old := v.priv
	if old == nil || !old.shared {
		return nil
	}
	h, err := call(pCreateMapping, ^uintptr(0), 0, pageExecRW, uintptr(old.size>>32), uintptr(old.size&0xFFFFFFFF), 0)
	if err != nil {
		return err
	}
	dst, err := call(pMapViewOfFile, h, fileMapWrite, 0, 0, 0)
	if err != nil {
		pCloseHandle.Call(h)
		return err
	}
	src, err := call(pMapViewOfFile, old.h, fileMapRead, 0, 0, 0)
	if err != nil {
		pUnmapViewOfFile.Call(dst)
		pCloseHandle.Call(h)
		return err
	}
	copy(unsafe.Slice((*byte)(ptr(dst)), old.size), unsafe.Slice((*byte)(ptr(src)), old.size))
	pUnmapViewOfFile.Call(src)
	pUnmapViewOfFile.Call(dst)
	p := &privSection{h: h, size: old.size, id: privIDs.Add(1)}
	as.privs = append(as.privs, p)
	for _, w := range as.views {
		if w.priv != old {
			continue
		}
		call(pUnmapViewOfFile2, as.h, uintptr(w.lo), memPreservePH)
		w.sec, w.priv = h, p
		if _, err := call(pMapViewOfFile3, h, as.h, uintptr(w.lo), uintptr(w.off), uintptr(w.hi-w.lo), memReplacePH, winProt(w.prot), 0, 0); err != nil {
			return err
		}
		p.refs++
		old.refs--
	}
	if old.refs == 0 {
		as.closePriv(old)
	}
	return nil
}
