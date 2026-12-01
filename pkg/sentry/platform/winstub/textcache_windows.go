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
	"maps"
	"slices"
	"os"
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
// original bytes for an exact comparison and a copy of the whole patch state after it,
// including the sections that hold the patched text. A later address space with the
// same history that maps the same bytes at the same range takes the state and maps
// the sections instead of copying, scanning and patching again. Sections are shared
// read-only; a later in-place patch (reseam, fixHead) copies one first (ownPriv).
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

// textCacheBytes bounds what the cache keeps of the entries with a state (original
// bytes, sections and state); past it, it starts over. textLightBytes bounds the
// bytes of the entries seen once (an exec of a PIE or of a dynamic binary lands at
// a random address and is seen once only); the oldest go first.
// WINSTUB_TEXTCACHE_MB and WINSTUB_TEXTLIGHT_MB change them (measurements,
// docs/results/3g-patch-cache.md).
var (
	textCacheBytes = envInt("WINSTUB_TEXTCACHE_MB", 128) << 20
	textLightBytes = envInt("WINSTUB_TEXTLIGHT_MB", 32) << 20
)

type textCache struct {
	mu         sync.Mutex
	m          map[textKey][]*textEntry
	bytes      int
	light      []*textEntry // entries without a state, oldest first (some may have one by now)
	lightBytes int
	serial     uint64
	hits       atomic.Uint64 // patches taken from the cache (diagnostics, tests)
	relocs     atomic.Uint64 // of them relocated (textreloc_windows.go)
	resets     int           // times the cache started over (diagnostics)
	evicted    int           // entries seen once that went out (diagnostics)
	areaHit    atomic.Uint64 // stub-area bytes hits wrote (tests)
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
	n, st := 0, 0
	for _, es := range c.m {
		for _, e := range es {
			n++
			if e.after != nil {
				st++
			}
		}
	}
	return fmt.Sprintf("%d entries (%d with a state), state bytes %d MB of %d, seen-once bytes %d MB of %d, %d resets, %d seen-once evicted, %d hits (%d relocated)",
		n, st, c.bytes>>20, textCacheBytes>>20, c.lightBytes>>20, textLightBytes>>20, c.resets, c.evicted, c.hits.Load(), c.relocs.Load())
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

// textEntry is one patch of orig after a history. The state after it (after) is
// kept only once a second address space has patched the same: text mapped once,
// such as the vDSO at its random address, costs just its bytes.
type textEntry struct {
	key       textKey
	orig      []byte
	after     *patchSnap // nil until the second patch
	histAfter [32]byte
	bases     [2]uint64 // of the address space whose state after is, 0 for a region without text
	size      int
	users     int  // address spaces using it now (textLookup to done)
	dropped   bool // out of the cache: the last user releases it
}

// textView is a text view of a snapshot: the entry holds a handle of its section.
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

// patchSnap is the patch state of an address space.
type patchSnap struct {
	nsites                             int
	vcur, fcur, ftop, gcur, gcommit    uint64
	pins                               fsPins
	siteCache                          map[uint64]siteInfo
	restartAt                          map[uint64]uint64
	ud2Sites, tailExact                map[uint64]bool
	fsCache                            map[fsKey]uint64
	fsVen                              []*fsVenInfo
	fsUD2, fsSplit, tails, heads       map[uint64][]byte
	textData                           map[uint64][]rng
	fsWhy                              map[uint64]string
	edges                              map[uint64]edge
	area                               []areaPiece
	texts                              []textView
	absAt                              []absRec
	relAt                              []relRec
	shared                             []sharedRec
	inPlace                            bool
	veneers                            *veneerRegistry // holds the veneers of shared (a cached state)
}

// textKeyFor returns the key of a patch of [lo,hi) now. A range across the two
// regions is not relative to one base: the bases go into the history (pinBases).
// The caller holds as.mu.
func (as *addressSpace) textKeyFor(lo, hi uint64) textKey {
	r := regionOf(lo)
	if regionOf(hi-1) != r {
		as.pinBases()
	}
	base := as.bases[r]
	if base == 0 {
		base = lo // (the first text of the region: textStore sets it)
	}
	return textKey{hist: as.hist, region: r, lo: lo - base, hi: hi - base}
}

// pinBases makes the history from now on depend on where the regions are: for
// operations that do not move with them.
func (as *addressSpace) pinBases() {
	if traceOn {
		Trace("text history: bases %#x %#x pinned", as.bases[0], as.bases[1])
	}
	as.histMix('B', as.bases[0], as.bases[1], 0)
}

// histUnmap records an unmap of [lo,hi) that touched text: each region's part
// relative to its base (a region without a base has no text, and nothing of it is
// in the patch state).
func (as *addressSpace) histUnmap(lo, hi uint64) {
	if traceOn {
		Trace("text history: unmap %#x-%#x (bases %#x %#x)", lo, hi, as.bases[0], as.bases[1])
	}
	for r, rr := range []rng{{lo, min(hi, 1 << 32)}, {max(lo, 1<<32), hi}} {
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

// textLookup returns the cached patch of the text content under k, or nil. The
// caller holds as.mu.
func (as *addressSpace) textLookup(k textKey, content []byte) *textEntry {
	if !textCacheOn || !as.histOK {
		return nil
	}
	c := &as.p.texts
	c.mu.Lock()
	es := append([]*textEntry(nil), c.m[k]...)
	for _, e := range es {
		e.users++
	}
	c.mu.Unlock()
	var hit *textEntry
	for _, e := range es {
		if hit == nil && bytes.Equal(content, e.orig) {
			hit = e
			continue
		}
		c.done(e)
	}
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

// textStore records the patch just made of orig under k (textKeyFor before the
// patch) at [lo,hi), and moves the history of as past it. e is the entry textLookup
// found, or nil (orig is then a copy of the original bytes). The caller holds as.mu.
func (as *addressSpace) textStore(k textKey, lo uint64, orig []byte, e *textEntry) {
	if !textCacheOn || !as.histOK {
		return
	}
	if as.bases[k.region] == 0 {
		as.bases[k.region] = lo
	}
	c := &as.p.texts
	if e != nil {
		// The second patch of these bytes after this history: keep the state.
		as.hist, as.histNew = e.histAfter, false
		c.mu.Lock()
		done := e.after != nil || e.dropped // (kept already, at other bases)
		c.mu.Unlock()
		if done {
			return
		}
		t0 := qpc()
		snap, size := as.snapshot()
		if profkeys.On {
			profkeys.Count("winstub snap: snapshot", qpc()-t0)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if e.after != nil || e.dropped {
			snap.release() // another address space was first
			return
		}
		e.after, e.bases, e.size = snap, as.bases, e.size+size
		c.lightBytes -= len(e.orig)
		c.bytes += e.size
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.serial++
	// The serial names these bytes: an address space only takes this entry after
	// comparing them, so equal histories mean equal text.
	as.histMix("tT"[k.region], k.lo, k.hi, c.serial)
	as.histNew = true
	e = &textEntry{key: k, orig: orig, histAfter: as.hist, size: len(orig)}
	if c.bytes > textCacheBytes {
		c.resets++
		if profkeys.On {
			profkeys.Count("winstub text cache: reset (state bytes over the bound)", 0)
		}
		for _, es := range c.m {
			for _, x := range es {
				if x.dropped = true; x.users == 0 {
					x.release()
				}
			}
		}
		c.m, c.bytes, c.light, c.lightBytes = nil, 0, nil, 0
	}
	if c.m == nil {
		c.m = map[textKey][]*textEntry{}
	}
	c.m[e.key] = append(c.m[e.key], e)
	c.light = append(c.light, e)
	c.lightBytes += len(orig)
	for c.lightBytes > textLightBytes && len(c.light) > 0 {
		x := c.light[0]
		c.light = c.light[1:]
		if x.after != nil || x.dropped {
			continue // has a state now (counted in c.bytes)
		}
		c.lightBytes -= len(x.orig)
		c.evicted++
		if profkeys.On {
			profkeys.Count("winstub text cache: seen-once entry evicted", 0)
		}
		x.dropped = true
		es := c.m[x.key]
		for i, y := range es {
			if y == x {
				es = append(es[:i:i], es[i+1:]...)
				break
			}
		}
		if len(es) == 0 {
			delete(c.m, x.key)
		} else {
			c.m[x.key] = es
		}
	}
}

func (e *textEntry) release() {
	if e.after != nil {
		e.after.release()
	}
}

func (s *patchSnap) release() {
	for _, t := range s.texts {
		pCloseHandle.Call(t.sec)
	}
	if s.veneers != nil {
		s.veneers.releaseSnap(s.shared)
	}
}

// snapshot copies the patch state of as. Every private text section becomes shared
// with the cache. The caller holds as.mu.
func (as *addressSpace) snapshot() (*patchSnap, int) {
	s := &patchSnap{
		nsites: as.nsites, vcur: as.vcur, fcur: as.fcur, ftop: as.ftop, gcur: as.gcur, gcommit: as.gcommit, pins: as.pins,
		siteCache: maps.Clone(as.siteCache), restartAt: maps.Clone(as.restartAt), ud2Sites: maps.Clone(as.ud2Sites),
		tailExact: maps.Clone(as.tailExact), fsCache: maps.Clone(as.fsCache), fsVen: append([]*fsVenInfo(nil), as.fsVen...),
		fsUD2: maps.Clone(as.fsUD2), fsSplit: maps.Clone(as.fsSplit), tails: maps.Clone(as.tails), heads: maps.Clone(as.heads),
		fsWhy: maps.Clone(as.fsWhy), edges: maps.Clone(as.edges), textData: maps.Clone(as.textData),
		absAt: slices.Clone(as.absAt), relAt: slices.Clone(as.relAt), shared: slices.Clone(as.shared), inPlace: as.inPlace,
		veneers: &as.p.veneers,
	}
	s.veneers.holdSnap(s.shared)
	size := 0
	for _, r := range as.areaUsed() {
		b := make([]byte, r.hi-r.lo)
		if r.lo >= stubasm.FSBig {
			copy(b, unsafe.Slice((*byte)(unsafe.Add(as.fbigView, r.lo-stubasm.FSBig)), len(b)))
		} else {
			copy(b, unsafe.Slice((*byte)(unsafe.Add(as.areaView, r.lo-stubasm.AreaLo)), len(b)))
		}
		s.area = append(s.area, areaPiece{r.lo, b})
		size += len(b)
	}
	for _, v := range as.views {
		if !v.isText() {
			continue
		}
		p := v.priv
		// A section is counted once, by the snapshot that first shares it: the
		// later snapshots of a history hold the same sections. Counting every view
		// of every snapshot grew with the square of the texts of a program, and
		// the bound then emptied the cache about once per container start.
		if !p.shared {
			size += int(p.size)
		}
		p.shared = true
		s.texts = append(s.texts, textView{lo: v.lo, hi: v.hi, off: v.off, sec: dupInto(^uintptr(0), p.h), size: p.size, id: p.id})
	}
	// The maps are copies on the Go heap (an estimate per entry).
	size += 64 * (len(s.siteCache) + len(s.restartAt) + len(s.ud2Sites) + len(s.tailExact) + len(s.fsCache) +
		len(s.fsVen) + len(s.fsUD2) + len(s.fsSplit) + len(s.tails) + len(s.heads) + len(s.textData) + len(s.fsWhy) +
		len(s.edges) + len(s.absAt) + len(s.relAt) + len(s.shared))
	return s, size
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

// applySnap makes s, the patch state after a history that continues the one of
// as up to histAfter, at bases, the state of as and maps its text views. The caller
// holds as.mu.
func (as *addressSpace) applySnap(s *patchSnap, histAfter [32]byte, bases [2]uint64) error {
	var t0 int64
	if profkeys.On {
		t0 = qpc()
	}
	as.nsites, as.vcur, as.fcur, as.ftop, as.gcur, as.pins = s.nsites, s.vcur, s.fcur, s.ftop, s.gcur, s.pins
	as.siteCache, as.restartAt, as.ud2Sites = maps.Clone(s.siteCache), maps.Clone(s.restartAt), maps.Clone(s.ud2Sites)
	as.tailExact, as.fsCache, as.fsVen = maps.Clone(s.tailExact), maps.Clone(s.fsCache), append([]*fsVenInfo(nil), s.fsVen...)
	as.fsUD2, as.fsSplit, as.tails, as.heads = maps.Clone(s.fsUD2), maps.Clone(s.fsSplit), maps.Clone(s.tails), maps.Clone(s.heads)
	as.fsWhy, as.edges, as.textData = maps.Clone(s.fsWhy), maps.Clone(s.edges), maps.Clone(s.textData)
	if as.textData == nil {
		as.textData = map[uint64][]rng{}
	}
	as.absAt, as.relAt, as.shared, as.inPlace = slices.Clone(s.absAt), slices.Clone(s.relAt), slices.Clone(s.shared), s.inPlace
	as.holdVeneers(s.shared)
	if profkeys.On {
		t1 := qpc()
		profkeys.Count("winstub snap apply: maps", t1-t0)
		t0 = t1
	}
	for as.fbigView != nil && as.gcommit < s.gcommit {
		if _, err := windows.VirtualAlloc(uintptr(as.fbigView)+uintptr(as.gcommit-stubasm.FSBig), uintptr(stubasm.FSBigChunk), windows.MEM_COMMIT, windows.PAGE_READWRITE); err != nil {
			as.histOK = false
			return err
		}
		as.gcommit += stubasm.FSBigChunk
	}
	for _, a := range s.area {
		if !as.fsPinCommit(a.addr, a.addr+uint64(len(a.b))) {
			as.histOK = false
			return errors.New("commit of the pinned %fs slots failed")
		}
		as.fsPut(a.addr, a.b) // (the stub area or the big area, by address)
	}
	for _, a := range s.area {
		as.p.texts.areaHit.Add(uint64(len(a.b)))
	}
	if profkeys.On {
		t1 := qpc()
		profkeys.Count("winstub snap apply: area", t1-t0)
		t0 = t1
		n := 0
		for _, a := range s.area {
			n += len(a.b)
		}
		profkeys.Count("winstub snap size: area bytes (as ns)", int64(n))
		profkeys.Count("winstub snap size: map entries (as ns)", int64(len(s.siteCache)+len(s.restartAt)+len(s.ud2Sites)+len(s.tailExact)+len(s.fsCache)+
			len(s.fsVen)+len(s.fsUD2)+len(s.fsSplit)+len(s.tails)+len(s.heads)+len(s.textData)+len(s.fsWhy)+len(s.edges)+len(s.absAt)+len(s.relAt)+len(s.shared)))
		profkeys.Count("winstub snap size: texts (as ns)", int64(len(s.texts)))
		defer func() { profkeys.Count("winstub snap apply: texts", qpc()-t0) }()
	}
	for _, t := range s.texts {
		if v := as.findView(t.lo); v != nil && v.lo == t.lo && v.hi == t.hi && v.priv != nil &&
			(v.priv.id == t.id || t.fix != nil && v.priv.srcID == t.id && v.priv.srcDelta == t.delta) {
			continue // the same section already (or the same relocated copy of it)
		}
		if profkeys.On {
			if t.fix != nil {
				profkeys.Count("winstub snap apply: text replaced, fixed copy (bytes as ns)", int64(t.size))
			} else {
				profkeys.Count("winstub snap apply: text replaced, shared (bytes as ns)", int64(t.size))
			}
		}
		if err := as.replaceText(t); err != nil {
			as.histOK = false
			return err
		}
	}
	as.hist, as.bases, as.histNew = histAfter, bases, false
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
