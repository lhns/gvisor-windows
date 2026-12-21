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
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/maphash"
	"log"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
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

// textCacheBytes is the bound a cache starts with and returns to: what it keeps
// (original bytes, sections and deltas) is wiped past it. A `podman run` in
// rewrite-fxsave keeps 262 MB, where 128 MB started over about once per run; 384 MB
// leaves headroom for workloads that patch more (docs/results/3zf-run-hotspot.md,
// 3g-patch-cache.md). WINSTUB_TEXTCACHE_MB changes it and fixes it (textFixed): the
// bound never grows then (ADR 0066).
var (
	textCacheBytes = envInt("WINSTUB_TEXTCACHE_MB", 384) << 20
	textFixed      = envInt("WINSTUB_TEXTCACHE_MB", -1) >= 0

	// textIdle without a lookup or a store returns a grown cache to its start bound.
	textIdle = time.Duration(envInt("WINSTUB_TEXTCACHE_IDLE_S", 1800)) * time.Second
	// textCheckEvery is how often a grown cache checks idleness and memory.
	textCheckEvery = 30 * time.Second
	// textTestAvailMB (>= 0) replaces the available memory the checks read.
	textTestAvailMB = envInt("WINSTUB_TEXTCACHE_TEST_AVAIL_MB", -1)
	// textTestCommitLow (>= 0) replaces lowCommit's answer (1: low).
	textTestCommitLow = envInt("WINSTUB_TEXTCACHE_TEST_COMMIT_LOW", -1)
)

const (
	textMinBound  = 384 << 20 // the cap never goes below it
	textMaxBound  = 1 << 30
	textLowPct    = 15      // % of physical memory that must stay available
	textDigestMin = 1 << 20 // pieces this large keep a digest once the cache has grown
	textChunk     = 1 << 20
)

var pGlobalMemoryStatusEx = k32.NewProc("GlobalMemoryStatusEx")

// physMem returns the total and the available physical memory (0, 0 if unknown).
func physMem() (total, avail uint64) {
	var m struct {
		length, load                         uint32
		totalPhys, availPhys, totalPageFile  uint64
		availPageFile, totalVirtual, availVA uint64
		availExtendedVirtual                 uint64
	}
	m.length = uint32(unsafe.Sizeof(m))
	if r, _, _ := pGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); r == 0 {
		return 0, 0
	}
	total, avail = m.totalPhys, m.availPhys
	if textTestAvailMB >= 0 {
		avail = uint64(textTestAvailMB) << 20
	}
	return total, avail
}

func lowMem() bool {
	total, avail := physMem()
	return total != 0 && avail*100 < total*textLowPct
}

// textLowCommitBytes is what the cache may hold while the system commit headroom
// is low (lowCommit): its sections are commit, and runsc dies when it runs out.
var textLowCommitBytes = 64 << 20

// lowCommit reports whether the system commit headroom is under the mark at which
// runsc also returns its free heap (runsc/boot/commitpressure_windows.go): an eighth
// of the commit limit, at least 1 GiB, or RUNSC_COMMIT_LOW_MB (0: never).
func lowCommit() bool {
	if textTestCommitLow >= 0 {
		return textTestCommitLow > 0
	}
	var m struct {
		length, load                         uint32
		totalPhys, availPhys, totalPageFile  uint64
		availPageFile, totalVirtual, availVA uint64
		availExtendedVirtual                 uint64
	}
	m.length = uint32(unsafe.Sizeof(m))
	if r, _, _ := pGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); r == 0 || m.totalPageFile == 0 {
		return false
	}
	mark := max(m.totalPageFile/8, 1<<30)
	if v, err := strconv.ParseUint(os.Getenv("RUNSC_COMMIT_LOW_MB"), 10, 64); err == nil {
		mark = v << 20
	}
	return m.availPageFile < mark
}

// chunkedSum is the digest of a large piece: the SHA-256 of the SHA-256 of each
// 1 MiB chunk (computed on all CPUs) followed by the length.
func chunkedSum(b []byte) [32]byte {
	n := (len(b) + textChunk - 1) / textChunk
	sums := make([][32]byte, n)
	var next atomic.Int64
	var wg sync.WaitGroup
	for w := min(n, runtime.NumCPU()); w > 0; w-- {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				sums[i] = sha256.Sum256(b[i*textChunk : min(len(b), (i+1)*textChunk)])
			}
		}()
	}
	wg.Wait()
	h := sha256.New()
	for i := range sums {
		h.Write(sums[i][:])
	}
	var l [8]byte
	binary.LittleEndian.PutUint64(l[:], uint64(len(b)))
	h.Write(l[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// seenSums: the digests made so far (profiling only, GVISOR_PROFSTATS).
var seenSums struct {
	sync.Mutex
	m map[[32]byte]struct{}
}

// lazySum hashes a piece once, when an entry needs it. With src (a piece that
// came from a file the Sentry owns) the digest is memoized (ADR 0066).
type lazySum struct {
	done bool
	v    [32]byte
	src  *textSrc
	c    *textCache
}

func (l *lazySum) of(b []byte) [32]byte {
	if !l.done {
		if l.src != nil {
			l.v = l.c.memoSum(l.src, b)
		} else {
			if profkeys.On { // (MB in the ms column: what neither hit, missed nor was refused)
				profkeys.Count("winstub text cache: digest without a source (MB)", int64(len(b)))
			}
			l.v = hashLarge(b)
		}
		l.done = true
	}
	return l.v
}

// hashLarge is chunkedSum with the profiling counters.
func hashLarge(b []byte) [32]byte {
	t0 := qpc()
	v := chunkedSum(b)
	if profkeys.On { // (the ms column; MB hashed: the count of "(MB) hashed")
		profkeys.Count("winstub text cache: SHA-256 of a large text", qpc()-t0)
		profkeys.Count("winstub text cache: SHA-256 of a large text (MB) hashed", int64(len(b)))
		// (the digest memo's upper bound: the same bytes digested before in this engine)
		seenSums.Lock()
		if _, ok := seenSums.m[v]; ok {
			profkeys.Count("winstub text cache: SHA-256 of bytes digested before (MB)", int64(len(b)))
		} else {
			if seenSums.m == nil {
				seenSums.m = map[[32]byte]struct{}{}
			}
			seenSums.m[v] = struct{}{}
		}
		seenSums.Unlock()
	}
	return v
}

// The digest memo (ADR 0066): the digest of a piece of text is computed once per
// unchanged source. The key is the file's content ID (never reused), its content
// generation, and the piece's offset in the file and length. A digest is stored
// only if the generation was ok and the same before the content was read and after
// it was hashed, so the digest is that of the content at that generation.

// textSrc is where a piece's bytes came from (platform.TextSource), with the
// generation read before the bytes were.
type textSrc struct {
	id, off uint64
	gen     func() (uint64, bool)
	g1      uint64
	ok1     bool
	stable  bool // ok and the same generation after the bytes were read as before
}

type memoKey struct{ id, gen, off, n uint64 }

// textMemoMax bounds the memo; it starts over when full.
const textMemoMax = 4096

type textMemo struct {
	mu sync.Mutex // a leaf: taken under textCache.mu, never around it
	m  map[memoKey][32]byte
}

func (t *textMemo) get(k memoKey) ([32]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	v, ok := t.m[k]
	return v, ok
}

func (t *textMemo) put(k memoKey, v [32]byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil || len(t.m) >= textMemoMax {
		t.m = make(map[memoKey][32]byte)
	}
	t.m[k] = v
}

func (t *textMemo) clear() {
	t.mu.Lock()
	t.m = nil
	t.mu.Unlock()
}

// memoSum is the digest of b, the content of the piece src names.
func (c *textCache) memoSum(src *textSrc, b []byte) [32]byte {
	count := func(what string) {
		if profkeys.On { // (MB in the ms column)
			profkeys.Count("winstub text cache: digest memo "+what+" (MB)", int64(len(b)))
		}
	}
	if !src.stable {
		count("refused")
		return hashLarge(b)
	}
	k := memoKey{src.id, src.g1, src.off, uint64(len(b))}
	if v, ok := c.memo.get(k); ok {
		count("hit")
		return v
	}
	v := hashLarge(b)
	if g2, ok2 := src.gen(); ok2 && g2 == src.g1 {
		c.memo.put(k, v)
		count("miss")
	} else {
		count("refused")
	}
	return v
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
	nonce   uint64 // drawn at the first use; with ctr it names each stored patch (ADR 0067)
	ctr     uint64
	disk    *diskCache    // the cache kept on disk across starts, nil if off (ADR 0067)
	hits    atomic.Uint64 // patches taken from the cache (diagnostics, tests)
	relocs  atomic.Uint64 // of them relocated (textreloc_windows.go)
	resets  int           // times the cache started over (diagnostics)
	lowWipe int           // of them because the system commit headroom was low
	areaHit atomic.Uint64 // stub-area bytes hits wrote (tests)

	memo textMemo // digests of unchanged file content (ADR 0066)

	// The bound (ADR 0066): set from textCacheBytes and textFixed at the first use.
	inited      bool
	bound, base int
	fixed       bool
	digest      atomic.Bool // pieces of textDigestMin and more keep a digest, not a copy
	timerOn     bool
	last        atomic.Int64 // time of the last lookup or store (UnixNano)
	// The distinct content stored since the last wipe: a statistic, so a 64-bit
	// fingerprint under a seed of this cache is enough (equality never uses it).
	seedOnce sync.Once
	seed     maphash.Seed
	seen     map[uint64]struct{}
	distinct int // size (as counted against the bound) of the entries with a new fingerprint
	// The same, as the cache will hold them once it has grown: a large entry
	// that keeps its bytes now holds a digest then.
	distinctHeld int
	// hint is the last grown bound, kept over an idle shrink: the next thrash of
	// the same program grows to it in one step.
	hint int
	// afterIdle: emptied by an idle shrink and not wiped since (regrowLocked).
	afterIdle bool
}

func (c *textCache) initLocked() {
	if !c.inited {
		c.inited, c.bound, c.base, c.fixed = true, textCacheBytes, textCacheBytes, textFixed
		var n [8]byte
		if _, err := rand.Read(n[:]); err != nil {
			panic(err)
		}
		c.nonce = binary.LittleEndian.Uint64(n[:])
	}
}

func (c *textCache) touch() { c.last.Store(time.Now().UnixNano()) }

func (c *textCache) fingerprint(b []byte) uint64 {
	c.seedOnce.Do(func() { c.seed = maphash.MakeSeed() })
	return maphash.Bytes(c.seed, b)
}

// dropLocked drops every entry (eviction was evaluated and rejected, results 3zf).
func (c *textCache) dropLocked() {
	for _, es := range c.m {
		for _, x := range es {
			if x.dropped = true; x.users == 0 {
				x.release()
			}
		}
	}
	c.m, c.bytes = nil, 0
	c.seen, c.distinct, c.distinctHeld = nil, 0, 0
	c.memo.clear()
}

// overflowLocked wipes the cache that is over its bound. If the content stored
// since the last wipe alone exceeds the bound, the program is too big for it: the
// bound grows (when memory allows) so that the next run of it fits; content stored
// again under new histories (.NET) only postpones a wipe and grows nothing.
func (c *textCache) overflowLocked() {
	c.resets++
	if profkeys.On {
		profkeys.Count("winstub text cache: reset (bytes over the bound)", 0)
	}
	if !c.fixed {
		grew := false
		if c.distinct > c.bound {
			if total, avail := physMem(); total != 0 && avail*100 >= total*textLowPct && !lowCommit() {
				capB := max(textMinBound, min(textMaxBound, int(total/10)))
				// At least 1.5 times the bound: the content counted at this wipe is only what came before the
				// overflow, and 1.25 times it held ClickHouse with a second wipe (443 MB for 419 to 433 MB held,
				// windows-profile 49878704371).
				if nb := min(capB, max(c.distinctHeld/4*5, c.bound/2*3, c.hint)); nb > c.bound {
					c.bound, c.hint, grew = nb, nb, true
					c.digest.Store(true)
					if profkeys.On { // (MB in the ms column)
						profkeys.Count("winstub text cache: grew (MB to)", int64(nb))
					}
					if !c.timerOn {
						c.timerOn = true
						time.AfterFunc(textCheckEvery, c.tick)
					}
				}
			}
		}
		if !grew && c.distinct <= c.bound && profkeys.On {
			profkeys.Count("winstub text cache: wipe without growth (repeated content)", 0)
		}
	}
	c.afterIdle = false
	c.dropLocked()
}

// regrowLocked raises the bound to the hint, without a wipe, when the cache that an
// idle shrink emptied fills past its start bound again: the program that grew it is
// back, and a wipe now would drop what its first run patched (two slow runs instead of
// one, windows-profile 49885787924). It reports whether it did.
func (c *textCache) regrowLocked() bool {
	if c.fixed || !c.afterIdle || c.hint <= c.bound {
		return false
	}
	c.afterIdle = false
	total, avail := physMem()
	if total == 0 || avail*100 < total*textLowPct || lowCommit() {
		return false
	}
	c.bound = min(c.hint, max(textMinBound, min(textMaxBound, int(total/10))))
	c.digest.Store(true)
	if profkeys.On { // (MB in the ms column)
		profkeys.Count("winstub text cache: grew to the hint after idle (MB to)", int64(c.bound))
	}
	if !c.timerOn {
		c.timerOn = true
		time.AfterFunc(textCheckEvery, c.tick)
	}
	return c.bytes <= c.bound
}

// shrinkLocked wipes a grown cache back to its start bound.
func (c *textCache) shrinkLocked(why string) {
	c.dropLocked()
	c.bound = c.base
	// After an idle shrink large entries stay digests: the program that grew the cache is
	// likely to come back, and its first run must fit the hint without a wipe (with its
	// original bytes kept it did not: windows-profile 49909871242).
	c.digest.Store(why == "idle" && c.hint > 0)
	c.afterIdle = why == "idle"
	if why != "idle" {
		c.hint = 0 // (memory is short: the next growth is sized by the program again)
	}
	if profkeys.On {
		profkeys.Count("winstub text cache: shrank, "+why, 0)
	}
}

// tick checks a grown cache for idleness and memory pressure; a server that
// makes no lookups must not hold the memory forever, and no store may come to
// notice.
func (c *textCache) tick() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bound > c.base {
		if time.Since(time.Unix(0, c.last.Load())) >= textIdle {
			c.shrinkLocked("idle")
		} else if lowMem() || lowCommit() {
			c.shrinkLocked("low memory")
		}
	}
	if c.bound > c.base {
		time.AfterFunc(textCheckEvery, c.tick)
	} else {
		c.timerOn = false
	}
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
	c.initLocked()
	n := 0
	for _, es := range c.m {
		n += len(es)
	}
	return fmt.Sprintf("%d entries, %d MB of %d, %d resets (%d at low commit), %d hits (%d relocated)%s",
		n, c.bytes>>20, c.bound>>20, c.resets, c.lowWipe, c.hits.Load(), c.relocs.Load(), c.disk.stats())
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
	serial    serial // the serial that went into histAfter (kept by an entry kept on disk)
	users     int    // address spaces using it now (textLookup to done), and the disk writer's queue
	dropped   bool   // out of the cache: the last user releases it
	fromDisk  bool   // loaded from the cache on disk (not written again)
}

// serial names one stored patch in the history: the nonce of the start that made it
// and a counter of that start. A bare counter would repeat in the next start, and a
// persisted history could then be taken by different bytes (ADR 0067).
type serial struct{ nonce, ctr uint64 }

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
	as.histMix('B', b[0], b[1], 0, 0)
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
			as.histMix("uU"[r], rr.lo-as.bases[r], rr.hi-as.bases[r], 0, 0)
		}
	}
}

// histMix records a text operation in the history of the address space.
func (as *addressSpace) histMix(op byte, a, b, c, d uint64) {
	if !as.histOK {
		return
	}
	var buf [32 + 1 + 32]byte
	copy(buf[:], as.hist[:])
	buf[32] = op
	binary.LittleEndian.PutUint64(buf[33:], a)
	binary.LittleEndian.PutUint64(buf[41:], b)
	binary.LittleEndian.PutUint64(buf[49:], c)
	binary.LittleEndian.PutUint64(buf[57:], d)
	as.hist = sha256.Sum256(buf[:])
	if histTrace {
		log.Printf("histtrace as=%p mix %c %#x %#x %#x %#x -> %x", as, op, a, b, c, d, as.hist[:8])
	}
}

// histTrace (WINSTUB_HISTTRACE=1) logs every lookup and history step of the text cache,
// to find where the histories of two engine starts part (ADR 0067 diagnostics).
var histTrace = os.Getenv("WINSTUB_HISTTRACE") == "1"

// textBufs keeps buffers of text read for a lookup whose patch was then taken
// from the cache (*[]byte).
var textBufs sync.Pool

// textBufMax is the largest buffer textBufs keeps: a pooled buffer stays until the
// pool is drained, and ClickHouse's 290 MB text kept 830 MB of them alive once its
// patches came from the cache (windows-profile 50341458209).
const textBufMax = 8 << 20

// textLookup returns the cached patch of the text content under k, or nil: of
// the entries with these bytes, one made at bases want if there is one (no
// relocation). The caller holds as.mu.
func (as *addressSpace) textLookup(k textKey, content []byte, want [2]uint64, src *textSrc) *textEntry {
	if !textCacheOn || !as.histOK {
		return nil
	}
	c := &as.p.texts
	sum := lazySum{src: src, c: c}
	c.touch()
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
	from := "mem"
	if hit == nil && c.disk != nil {
		hit, from = c.diskLookup(k, content, want, &sum), "disk"
	}
	if histTrace {
		res := "miss"
		if hit != nil {
			res = from
		}
		var id, off uint64
		if src != nil {
			id, off = src.id, src.off
		}
		log.Printf("histtrace as=%p lookup r%d %#x-%#x n %d data %x hist %x file %#x off %#x: %s", as, k.region, k.lo, k.hi, len(content), sha256.Sum256([]byte(k.data)), k.hist[:8], id, off, res)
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

// hasDigestEntry says whether an entry of n bytes under k holds a digest, not its bytes.
func (c *textCache) hasDigestEntry(k textKey, n int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, x := range c.m[k] {
		if x.n == n && x.orig == nil {
			return true
		}
	}
	return false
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
func (as *addressSpace) textStore(k textKey, lo uint64, orig []byte, d *patchSnap, size int, src *textSrc) {
	if !textCacheOn || !as.histOK {
		if d != nil {
			d.release()
		}
		return
	}
	bases := as.basesWith(k, lo)
	as.bases = bases
	c := &as.p.texts
	sum := lazySum{src: src, c: c}
	big := len(orig) >= textDigestMin
	if big && (c.digest.Load() || c.hasDigestEntry(k, len(orig))) {
		sum.of(orig) // (outside the cache's lock: a huge text takes a while)
	}
	// Under the lock the digest is only compared, never made through the memo: its
	// generation reader must not run there (ADR 0066). An entry that appeared since
	// the check above is hashed in place, as before the memo.
	sum.src = nil
	var fp uint64
	if d != nil {
		fp = c.fingerprint(orig)
	}
	c.touch()
	if e := as.textStoreLocked(c, k, orig, d, size, big, &sum, fp, bases); e != nil {
		c.disk.offer(c, e) // (pinned by textStoreLocked)
	}
}

// textStoreLocked is the part of textStore that holds c.mu. It returns the entry
// it stored if the cache on disk wants it, with one more user for the disk writer.
func (as *addressSpace) textStoreLocked(c *textCache, k textKey, orig []byte, d *patchSnap, size int, big bool, sum *lazySum, fp uint64, bases [2]uint64) *textEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.initLocked()
	c.ctr++
	// The serial names these bytes: an address space only takes this entry after
	// comparing them, so equal histories mean equal text. It is start-unique (the
	// nonce), as a persisted history must not be reproduced by other bytes (ADR 0067).
	sr := serial{c.nonce, c.ctr}
	as.histMix("tT"[k.region], k.lo, k.hi, sr.nonce, sr.ctr)
	as.histNew = true
	if d == nil {
		return nil // (nothing to take: the history is this address space's own from here)
	}
	// A refused hit is patched again and would be stored next to the entry it
	// refused, with the same bytes. One made at the same bases would never be
	// taken (the lookup takes the other), and execs at random bases would add one
	// each: keep at most maxSameBytes of them.
	same := 0
	for _, x := range c.m[k] {
		if x.n == len(orig) && x.same(orig, sum) {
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
		return nil
	}
	e := &textEntry{key: k, orig: orig, n: len(orig), after: d, histAfter: as.hist, bases: bases, size: len(orig) + size, serial: sr}
	if big && sum.done && c.digest.Load() { // (entries made before the growth keep their bytes)
		e.sum, e.orig, e.size = sum.v, nil, size
	}
	c.insertLocked(e, fp)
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
	if c.disk.wants() {
		e.users++
		return e
	}
	return nil
}

// insertLocked adds e to the cache, wiping or growing it first if it is over its bound
// (ADR 0066); fp is the fingerprint of the original bytes. An entry loaded from disk
// goes through it as well, so the bound counts it.
func (c *textCache) insertLocked(e *textEntry, fp uint64) {
	if c.bound > c.base && (lowMem() || lowCommit()) {
		c.shrinkLocked("low memory")
	}
	// Short of host commit, the cache holds little: a wipe gives back the sections
	// no address space maps (a slower exec is better than runsc out of commit).
	if c.bytes > textLowCommitBytes && lowCommit() {
		c.dropLocked()
		c.resets++
		c.lowWipe++
		if profkeys.On {
			profkeys.Count("winstub text cache: wiped, low commit", 0)
		}
	}
	if c.bytes > c.bound && !c.regrowLocked() {
		c.overflowLocked()
	}
	if c.m == nil {
		c.m = map[textKey][]*textEntry{}
	}
	if c.seen == nil {
		c.seen = map[uint64]struct{}{}
	}
	if _, ok := c.seen[fp]; !ok {
		c.seen[fp] = struct{}{}
		c.distinct += e.size
		c.distinctHeld += e.size
		if e.orig != nil && len(e.orig) >= textDigestMin {
			c.distinctHeld -= len(e.orig)
		}
	}
	c.m[e.key] = append(c.m[e.key], e)
	c.bytes += e.size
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
		p = &privSection{h: dupInto(^uintptr(0), t.sec), refs: 1, size: t.size, shared: true, id: t.id, kind: privCached}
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
	p := &privSection{h: h, size: old.size, id: privIDs.Add(1), kind: privOwned}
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
