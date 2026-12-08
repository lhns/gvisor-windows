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
	"os"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// SectionFile is the part of a memmap.File the platform needs on Windows:
// the section objects (and offsets in them) that back a file range, to map them
// into stub processes. *pgalloc.MemoryFile implements it.
type SectionFile interface {
	memmap.File
	Sections(fr memmap.FileRange) []pgalloc.SectionRange
}

// ReadOnlySectionFile is a memmap.File whose pages are those of a read-only
// section, at the same offsets (an image mapping): its read-only, non-executable
// mappings are mapped into stubs from that section instead of being copied.
type ReadOnlySectionFile interface {
	memmap.File
	ReadOnlySection() windows.Handle
}

// shareReadOnly can be turned off (WINSTUB_NOSHARE) to compare with copying.
var shareReadOnly = os.Getenv("WINSTUB_NOSHARE") == ""

var (
	errDead        = errors.New("winstub: the stub process is gone")
	errOutOfRange  = errors.New("winstub: address outside the guest range")
	errNoSection   = errors.New("winstub: the memory file does not expose sections")
	errSealed      = errors.New("winstub: range overlaps the stub's own mappings")
	errNotFree     = errors.New("winstub: range is not inside the reserved guest range")
	errUnsupported = errors.New("winstub: unsupported")
)

// privSection is a section holding the patched private copy of a text range. It
// is shared (reference counted) by the views a partial unmap leaves behind.
type privSection struct {
	h    uintptr
	refs int
	size uint64
	id   uint64 // (privIDs)
	// A relocated copy of the cached section srcID, moved by srcDelta (textreloc_windows.go).
	srcID, srcDelta uint64
	// shared: the text cache maps this section into other address spaces too; it
	// is copied before it is patched in place (ownPriv).
	shared bool
}

// view is one mapped range of the stub's address space. Its backing is a section
// range; the Windows protection is uniform over the view.
//
// Execute permission requested together with write: the view is the shared memory
// mapped read-write-execute, unpatched (rwx, ADR 0031).
//
// lazy: anonymous memory the guest made read-execute, or the text of a file that
// has no information to tell code from data (ADR 0047). The view is the memory,
// read-only; the first instruction fetch from a page faults and
// patchLazy replaces that page by a patched private copy.
type view struct {
	lo, hi uint64
	sec    uintptr
	off    uint64 // offset of lo in sec
	prot   int
	priv   *privSection
	sys    bool
	lazy   bool
	// raw marks a private executable copy that is not patched text (ADR 0049:
	// the mappings of a translated process other than the translator's): no
	// consumer of patched text may treat it as one.
	raw bool
	// walk: the view is (a page of) the lazy text of a file, patched by the flow of
	// the code that runs (walk.go); the lazy view and the pages patched from it
	// share it.
	walk *walkText
}

// rwx reports whether v is guest memory mapped writable and executable (ADR 0031).
func (v *view) rwx() bool { return !v.sys && v.priv == nil && v.prot&(protW|protX) == protW|protX }

// addressSpace implements platform.AddressSpace on one stub process.
type addressSpace struct {
	platform.NoAddressSpaceIO

	p        *Platform
	h        uintptr // stub process
	hMain    uintptr
	wpid     uint32
	dead     atomic.Bool
	released atomic.Bool
	// cpuJob is the CPU group the stub joined (cpujob_windows.go): it cannot leave
	// it, so it is not recycled.
	cpuJob atomic.Pointer[cpuJob]
	loopDone chan struct{}
	started  chan error

	// mu guards everything below up to tmu.
	mu        sync.Mutex
	free      []rng // placeholders, maximal (never adjacent), sorted
	views     []*view
	areaSec   uintptr
	ctlSec    uintptr
	areaView  unsafe.Pointer
	ctlView   unsafe.Pointer
	nsites    int
	vcur      uint64
	siteCache map[uint64]siteInfo
	restartAt map[uint64]uint64
	ud2Sites  map[uint64]bool
	fbigSec   uintptr // the big %fs veneer area (rewrite mode)
	fbigView  unsafe.Pointer
	gcur      uint64 // next free address in it
	gcommit   uint64 // end of its committed part
	pins      fsPins // pinned slots in use (at its top)
	fcur      uint64 // next free address in the %fs veneer area
	ftop      uint64 // end of the free space shared by syscall veneers (up from vcur) and overflowing %fs veneers (down)
	fsCache   map[fsKey]uint64
	fsVen     []*fsVenInfo
	fsUD2     map[uint64][]byte
	fsSplit   map[uint64][]byte // first bytes of %fs instructions that continue in the next piece, by address
	fsWhy     map[uint64]string // why a %fs instruction stayed ud2, and how often the debugger ran it (diagnostics)
	fsHits    map[uint64]uint32
	tails     map[uint64][]byte // original last bytes of the text ranges mapped, by end address
	tailExact map[uint64]bool   // the tail starts on an instruction boundary the decoder found
	heads     map[uint64][]byte // original first bytes of text mapped with nothing below it, by start address (reseam)
	textData  map[uint64]textInfo // data and unsure ranges of the text piece mapped there, as offsets in it (textdata_windows.go)
	privs     []*privSection
	edges     map[uint64]edge
	// What relocating the patch state must change (textreloc_windows.go).
	absAt  []absRec
	relAt  []relRec
	shared []sharedRec
	jr     *journal // what the patch in progress changes (textdelta_windows.go)
	// The shared veneers as holds (veneers_windows.go): every one it got, until
	// it is released, whether its site is still mapped or not.
	vheld map[*sharedVen]bool

	createMu  sync.Mutex // serializes thread creation
	lastEvent atomic.Value
	// diagnostics: threads ended with TerminateThread instead of by themselves
	nTermFallback   atomic.Uint32
	nThreadReplaced atomic.Uint32
	// debug-event counts: events handled, %fs instructions run by the debugger, stops moved out of a veneer
	nEvents, nFSInline, nFSFix           atomic.Uint64
	nFSRepair, nFSGenuine, nFSRepairFail atomic.Uint64 // %fs bases restored by the repair routine, faults it reported
	nFSPreRepair                         atomic.Uint64 // threads sent through the repair routine at another thread's event (preRepairOthers)
	preBuf                               []*thread     // preRepairOthers' scratch (debug loop only)
	preCtx                               *ctxBuf
	evClass                              string        // GVISOR_PROFSTATS: what the debug loop's current event is (debug loop only)
	tmu                                  sync.Mutex
	byTid                                map[uint32]*thread
	slots                                [stubasm.MaxThreads]*thread
	freeSlots                            []int

	holesDone atomic.Bool

	// gen counts the owners of the stub process (recycle_windows.go); relMu
	// serializes emptying it with freeThread.
	gen   atomic.Uint64
	relMu sync.Mutex

	lastScanNS int64 // trace: time of the last scan lookup

	// The execute breakpoints on unreached syscall candidates of lazy file text
	// (dr_windows.go): drMu guards them, and thread.drHave.
	drMu     sync.Mutex
	drWant   drSet
	drDirty  bool // drWant changed since the threads were last told
	drLogged bool

	// hist is the history of text operations of this address space, histOK false
	// once it is not tracked (textcache_windows.go).
	hist   [32]byte
	histOK bool
	bases  [2]uint64 // of the history's regions (textcache_windows.go)
	// histNew: the history holds a patch this address space made itself (a miss),
	// so later lookups miss too (diagnostics: root misses against follow-on misses).
	histNew bool
}

func newAddressSpace(p *Platform) *addressSpace {
	return &addressSpace{
		p: p, loopDone: make(chan struct{}), started: make(chan error, 1),
		histOK: true,
		vcur: stubasm.Veneers, siteCache: map[uint64]siteInfo{}, restartAt: map[uint64]uint64{},
		ud2Sites: map[uint64]bool{}, fcur: stubasm.FSVeneers, ftop: stubasm.VeneersShared, fsCache: map[fsKey]uint64{}, fsUD2: map[uint64][]byte{}, fsSplit: map[uint64][]byte{}, fsWhy: map[uint64]string{}, fsHits: map[uint64]uint32{}, tails: map[uint64][]byte{}, tailExact: map[uint64]bool{}, heads: map[uint64][]byte{}, textData: map[uint64]textInfo{}, byTid: map[uint32]*thread{}, edges: map[uint64]edge{},
	}
}

// ---- placeholders and views -------------------------------------------------

// reserve turns every free, 64 KB-aligned gap of [ReserveMin, ReserveMax) into a
// placeholder, so that Windows can never place an allocation of its own there.
func (as *addressSpace) reserve(used []rng) error {
	cur := stubasm.ReserveMin
	used = append(append([]rng(nil), used...), rng{stubasm.WinWindow, stubasm.WinWindow + stubasm.WinWindowSize})
	sort.Slice(used, func(i, j int) bool { return used[i].lo < used[j].lo })
	add := func(s, e uint64) error {
		s = (s + 0xFFFF) &^ 0xFFFF
		e &^= 0xFFFF
		if e <= s {
			return nil
		}
		if _, err := call(pVirtualAlloc2, as.h, uintptr(s), uintptr(e-s), memReserve|memPlaceholder, pageNoAccess, 0, 0); err != nil {
			return fmt.Errorf("VirtualAlloc2 placeholder %#x-%#x: %w", s, e, err)
		}
		as.free = append(as.free, rng{s, e})
		return nil
	}
	for _, u := range used {
		if u.hi <= cur {
			continue
		}
		if u.lo > cur {
			if err := add(cur, min(u.lo, stubasm.ReserveMax)); err != nil {
				return err
			}
		}
		cur = max(cur, u.hi)
	}
	if cur < stubasm.ReserveMax {
		return add(cur, stubasm.ReserveMax)
	}
	return nil
}

func (as *addressSpace) freeIndex(lo uint64) int {
	return sort.Search(len(as.free), func(i int) bool { return as.free[i].hi > lo })
}

// freeInsert records r as a placeholder and merges it with adjacent ones.
func (as *addressSpace) freeInsert(r rng) {
	i := sort.Search(len(as.free), func(i int) bool { return as.free[i].lo >= r.lo })
	cur := r
	if i > 0 && as.free[i-1].hi == cur.lo {
		u := rng{as.free[i-1].lo, cur.hi}
		as.coalesce(u)
		cur = u
		as.free = append(as.free[:i-1], as.free[i:]...)
		i--
	}
	if i < len(as.free) && as.free[i].lo == cur.hi {
		u := rng{cur.lo, as.free[i].hi}
		as.coalesce(u)
		cur = u
		as.free = append(as.free[:i], as.free[i+1:]...)
	}
	as.free = append(as.free, rng{})
	copy(as.free[i+1:], as.free[i:])
	as.free[i] = cur
}

// coalesce merges the adjacent placeholders that exactly cover u. A failure means
// Windows already merged them.
func (as *addressSpace) coalesce(u rng) {
	if _, err := call(pVirtualFreeEx, as.h, uintptr(u.lo), uintptr(u.hi-u.lo), memRelease|memCoalesce); err != nil {
		debugf("coalesce %v: %v", u, err)
	}
}

// carve makes r a placeholder of its own (it must be inside one free placeholder).
func (as *addressSpace) carve(r rng) error {
	i := as.freeIndex(r.lo)
	if i >= len(as.free) || as.free[i].lo > r.lo || as.free[i].hi < r.hi {
		return fmt.Errorf("%w: %v", errNotFree, r)
	}
	m := as.free[i]
	if m != r {
		if _, err := call(pVirtualFreeEx, as.h, uintptr(r.lo), uintptr(r.hi-r.lo), memRelease|memPreservePH); err != nil {
			return fmt.Errorf("split placeholder %v in %v: %w", r, m, err)
		}
	}
	var rest []rng
	if m.lo < r.lo {
		rest = append(rest, rng{m.lo, r.lo})
	}
	if r.hi < m.hi {
		rest = append(rest, rng{r.hi, m.hi})
	}
	as.free = append(as.free[:i], append(rest, as.free[i+1:]...)...)
	return nil
}

func (as *addressSpace) insertView(v *view) {
	i := sort.Search(len(as.views), func(i int) bool { return as.views[i].lo >= v.lo })
	as.views = append(as.views, nil)
	copy(as.views[i+1:], as.views[i:])
	as.views[i] = v
}

func (as *addressSpace) findView(a uint64) *view {
	i := sort.Search(len(as.views), func(i int) bool { return as.views[i].hi > a })
	if i < len(as.views) && as.views[i].lo <= a {
		return as.views[i]
	}
	return nil
}

// mapView maps v (whose range must be free or already carved out) and records it.
func (as *addressSpace) mapView(v *view) error {
	r := rng{v.lo, v.hi}
	if err := as.carve(r); err != nil {
		return err
	}
	if _, err := call(pMapViewOfFile3, v.sec, as.h, uintptr(v.lo), uintptr(v.off), uintptr(v.hi-v.lo), memReplacePH, winProt(v.prot), 0, 0); err != nil {
		as.freeInsert(r)
		return fmt.Errorf("MapViewOfFile3 %v: %w", r, err)
	}
	as.insertView(v)
	return nil
}

// removeRange unmaps [lo,hi) and remaps what is left of partially covered views
// (Windows can only unmap a view as a whole).
func (as *addressSpace) removeRange(lo, hi uint64) error {
	i := sort.Search(len(as.views), func(i int) bool { return as.views[i].hi > lo })
	j := i
	for j < len(as.views) && as.views[j].lo < hi {
		if as.views[j].sys {
			return errSealed
		}
		j++
	}
	if i == j {
		return nil
	}
	// The piece left above hi keeps its data ranges.
	var dataAbove textInfo
	for _, v := range as.views[i:j] {
		if d, ok := as.textData[v.lo]; ok && v.hi > hi {
			dataAbove = d.shifted(hi - v.lo)
		}
	}
	changed := as.purgeSites(lo, hi)
	if !dataAbove.empty() {
		as.textData[hi] = dataAbove
	}
	for k, e := range as.edges {
		o := e
		if k > lo && k <= hi {
			e.tail0f = false
		}
		if k >= lo && k < hi {
			e.head05 = false
		}
		as.edges[k] = e
		changed = changed || e != o
	}
	olds := append([]*view(nil), as.views[i:j]...)
	for _, v := range olds {
		changed = changed || v.isText()
	}
	if changed {
		as.histUnmap(lo, hi)
	}
	// Where a private text view is cut, the new ends may form a split syscall
	// with a range mapped there later: remember what the surviving pieces end
	// and begin with (reading the text before it is unmapped).
	var leftTail, rightHead bool
	for _, v := range olds {
		if v.priv == nil || v.raw {
			continue
		}
		if v.lo < lo {
			if b, ok := as.readStub(lo-1, 1); ok && b[0] == 0x0F {
				if piece, ok := as.readStub(v.lo, int(lo-v.lo)); ok {
					leftTail = scanText(piece, 0, false, nil).tail0f
				}
			}
		}
		if v.hi > hi {
			if b, ok := as.readStub(hi, 1); ok && b[0] == 0x05 {
				rightHead = true
			}
		}
	}
	as.views = append(as.views[:i], as.views[j:]...)
	var pieces []*view
	for _, v := range olds {
		if _, err := call(pUnmapViewOfFile2, as.h, uintptr(v.lo), memPreservePH); err != nil {
			// The guest would keep the old pages there.
			log.Printf("winstub: unmapping the view %#x-%#x of stub pid %d failed: %v", v.lo, v.hi, as.wpid, err)
		}
		as.freeInsert(rng{v.lo, v.hi})
		if v.lo < lo {
			pieces = append(pieces, v.slice(v.lo, lo))
		}
		if v.hi > hi {
			pieces = append(pieces, v.slice(hi, v.hi))
		}
	}
	var err error
	for _, pc := range pieces {
		if e := as.mapView(pc); e != nil && err == nil {
			err = e
		}
	}
	if leftTail {
		e := as.edges[lo]
		e.tail0f = true
		as.edges[lo] = e
	}
	if rightHead {
		e := as.edges[hi]
		e.head05 = true
		as.edges[hi] = e
	}
	for _, v := range olds {
		as.unrefPriv(v.priv)
	}
	return err
}

// slice returns the part [lo,hi) of v as a new view (taking a reference on its
// private section).
func (v *view) slice(lo, hi uint64) *view {
	n := *v
	n.lo, n.hi = lo, hi
	n.off = v.off + (lo - v.lo)
	if n.priv != nil {
		n.priv.refs++
	}
	return &n
}

func (as *addressSpace) unrefPriv(p *privSection) {
	if p == nil {
		return
	}
	p.refs--
	if p.refs == 0 {
		as.closePriv(p)
	}
}

func (as *addressSpace) closePriv(p *privSection) {
	pCloseHandle.Call(p.h)
	for i, q := range as.privs {
		if q == p {
			as.privs = append(as.privs[:i], as.privs[i+1:]...)
			break
		}
	}
}

// isText reports whether v is patched text (a private executable copy).
func (v *view) isText() bool { return v.priv != nil && !v.raw && v.prot&protX != 0 }

// newPrivate creates a private section holding content.
func (as *addressSpace) newPrivate(content []byte) (*privSection, error) {
	n := uint64(len(content))
	h, err := call(pCreateMapping, ^uintptr(0), 0, pageExecRW, uintptr(n>>32), uintptr(n&0xFFFFFFFF), 0)
	if err != nil {
		return nil, fmt.Errorf("CreateFileMapping(%d): %w", n, err)
	}
	b, err := call(pMapViewOfFile, h, fileMapWrite, 0, 0, 0)
	if err != nil {
		pCloseHandle.Call(h)
		return nil, fmt.Errorf("MapViewOfFile: %w", err)
	}
	copy(unsafe.Slice((*byte)(ptr(b)), n), content)
	pUnmapViewOfFile.Call(b)
	p := &privSection{h: h, refs: 1, size: n, id: privIDs.Add(1)}
	as.privs = append(as.privs, p)
	return p, nil
}

// ---- platform.AddressSpace --------------------------------------------------

func accessBits(at hostarch.AccessType) int {
	p := 0
	if at.Read {
		p |= protR
	}
	if at.Write {
		p |= protW | protR
	}
	if at.Execute {
		p |= protX
	}
	return p
}

// MapFile implements platform.AddressSpace.MapFile.
func (as *addressSpace) MapFile(addr hostarch.Addr, f memmap.File, fr memmap.FileRange, at hostarch.AccessType, precommit bool) error {
	return as.mapFile(addr, f, fr, at, precommit, nil, nil, false, false, false)
}

// MapFileUnpatched implements platform.UnpatchedMapper.MapFileUnpatched (ADR
// 0049): executable memory that is neither scanned nor patched. The memory file
// is mapped as it is (shared, as an executable and writable mapping is); other
// files are copied unpatched into private memory.
func (as *addressSpace) MapFileUnpatched(addr hostarch.Addr, f memmap.File, fr memmap.FileRange, at hostarch.AccessType, precommit bool) error {
	return as.mapFile(addr, f, fr, at, precommit, nil, nil, false, false, true)
}

// mapFile is MapFile with the data ranges of text (MapFileText); lazyText: code
// in the mapping is patched lazily (MapFileLazy); raw: an executable range is
// mapped unpatched (MapFileUnpatched), which overrides lazyText.
func (as *addressSpace) mapFile(addr hostarch.Addr, f memmap.File, fr memmap.FileRange, at hostarch.AccessType, precommit bool, data, unsure []hostarch.AddrRange, lazyText, file, raw bool) error {
	if as.dead.Load() {
		return errDead
	}
	if profkeys.On {
		t0 := qpc()
		defer func() { profkeys.Count("winstub MapFile: "+at.String(), qpc()-t0) }()
	}
	sf, isSec := f.(SectionFile)
	lo, hi := uint64(addr), uint64(addr)+fr.Length()
	if traceOn {
		t0 := qpc()
		defer func() { Trace("MapFile %#x-%#x %v sec %v %T %.3fms", lo, hi, at, isSec, f, float64(qpc()-t0)/1e6) }()
	}
	if lo < stubasm.GuestMin || hi > stubasm.GuestMax || hi < lo {
		return errOutOfRange
	}
	prot := accessBits(at)
	// Text is copied, scanned and patched. A file that is not the memory file
	// (an image mapping, say) has no section to map: its read-only mappings are
	// copied into private memory too; a writable one cannot be shared.
	isText := prot&protX != 0 && prot&protW == 0 && !raw
	// Anonymous memory made executable without write, and the text of a file with
	// nothing to tell its code from its data, is not scanned now: it is mapped
	// read-only and a page is patched when the guest first runs it (ADR 0047), so the
	// pages that never run keep the guest's bytes. (A file that is not the memory
	// file is copied into private memory, or its read-only section is shared.)
	lazy := isText && lazyText && lazyOn
	if lazy {
		isText = false
	}
	if !isSec && prot&protW != 0 {
		return errNoSection
	}
	read := func(content []byte) ([]byte, error) {
		if content == nil {
			content = make([]byte, fr.Length())
		}
		bs, err := f.MapInternal(fr, hostarch.Read)
		if err != nil {
			return nil, err
		}
		if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(content)), bs); err != nil {
			return nil, err
		}
		return content, nil
	}
	// The lazy text of a file is patched by the flow of the code that runs: the
	// mapping's original bytes are kept for the walk, whatever the view holds.
	var walk *walkText
	if lazy && file {
		orig, err := read(nil)
		if err != nil {
			return err
		}
		walk = newWalkText(lo, hi, orig)
	}
	// A read-only mapping of a file that is a read-only section (an erofs image)
	// is shared with the other processes: the stub maps the file's own pages.
	if rf, ok := f.(ReadOnlySectionFile); ok && !isSec && !isText && !raw && prot&protW == 0 && shareReadOnly {
		if h := rf.ReadOnlySection(); h != 0 {
			as.mu.Lock()
			err := as.removeRange(lo, hi)
			if err == nil {
				err = as.mapView(&view{lo: lo, hi: hi, sec: uintptr(h), off: fr.Start, prot: protR, lazy: lazy, walk: walk})
			}
			as.mu.Unlock()
			if err == nil {
				return nil
			}
			debugf("mapping the image section at %#x failed (%v); copying", lo, err)
		}
	}
	var srs []pgalloc.SectionRange
	if isSec && !isText {
		srs = sf.Sections(fr)
	}

	var content []byte
	var buf *[]byte // (content of text, back to textBufs if the cache has its patch)
	if !isSec && !isText {
		var err error
		if walk != nil {
			content = walk.orig // (newPrivate copies it)
		} else if content, err = read(nil); err != nil {
			return err
		}
	} else if isText {
		// Read before as.mu, which Switch takes on every syscall return: the pages
		// of a cold file fault in here.
		buf, _ = textBufs.Get().(*[]byte)
		if buf == nil || uint64(cap(*buf)) < fr.Length() {
			b := make([]byte, fr.Length())
			buf = &b
		}
		var err error
		if content, err = read((*buf)[:fr.Length()]); err != nil {
			return err
		}
	}

	as.mu.Lock()
	defer as.mu.Unlock()
	if err := as.removeRange(lo, hi); err != nil {
		return err
	}
	if content != nil && !isText {
		ps, err := as.newPrivate(content)
		if err != nil {
			return err
		}
		v := &view{lo: lo, hi: hi, sec: ps.h, prot: protR, priv: ps, lazy: lazy, walk: walk}
		if raw {
			v.prot, v.raw = prot, true
		}
		if err := as.mapView(v); err != nil {
			as.unrefPriv(ps)
			return err
		}
		return nil
	}
	if isText {
		return as.mapText(lo, hi, content, buf, data, unsure, nil, nil)
	}
	// Anonymous memory to be patched lazily (lazy): the shared memory, read-only.
	// Execute with write (a JIT's code cache): the shared memory, writable and
	// executable at once and unpatched (ADR 0031). A JIT keeps data next to its code
	// and reads it back (HotSpot's code blobs, results 2x), so a patch would change
	// the guest's data; a syscall in such memory is not supported (ADR 0030), and an
	// %fs instruction runs through the debugger when it faults (fsFault).
	for _, sr := range srs {
		va := lo + (sr.FileOffset - fr.Start)
		v := &view{lo: va, hi: va + sr.Length, sec: uintptr(sr.Section), off: sr.SectionOffset, prot: prot}
		if lazy {
			v.prot, v.lazy, v.walk = protR, true, walk
		}
		if err := as.mapView(v); err != nil {
			return err
		}
	}
	return nil
}

// mapText patches content, the text that is to be mapped read-execute at
// [lo,hi), and maps it (taking the patch from the text cache if it has one). What
// was mapped there is removed already; the caller holds as.mu. buf is content's
// buffer if it came from textBufs. reach (not nil) makes it a piece of lazy file
// text: the runs of reached instructions, relative to lo (walk.go). starts are known
// instruction starts, relative to lo (where lazy anonymous text was first fetched).
func (as *addressSpace) mapText(lo, hi uint64, content []byte, buf *[]byte, data, unsure []hostarch.AddrRange, reach []span, starts []uint64) error {
	// The same bytes patched after the same history before: take the result.
	t0 := qpc()
	k := as.textKeyFor(lo, hi)
	rel := textInfo{data: relData(lo, hi, data), unsure: relData(lo, hi, unsure), starts: starts}
	if reach != nil {
		rel.walked = true
		for _, r := range reach {
			rel.reach = append(rel.reach, rng{uint64(r.lo), uint64(r.hi)})
		}
	}
	k.data = dataKey(rel)
	want := as.basesWith(k, lo)
	e := as.textLookup(k, content, want)
	refused := ""
	if e != nil {
		defer as.p.texts.done(e)
		as.p.texts.mu.Lock()
		snap, bases := e.after, e.bases
		as.p.texts.mu.Unlock()
		n, why, moved := snap, "", bases != want
		if moved {
			// Made at other places: move it there (textreloc_windows.go).
			n, why = nil, "relocation off"
			if textRelocOn {
				var d [2]uint64
				why = ""
				for r := range d {
					if (bases[r] == 0) != (want[r] == 0) {
						why = "regions differ"
					}
					d[r] = want[r] - bases[r]
				}
				if why == "" {
					n, why = as.relocSnap(snap, d)
				}
			}
		}
		if n != nil {
			var before *fullState
			if deltaCheck {
				before = as.fullState()
			}
			err := as.applyDelta(n, e.histAfter, want)
			if before != nil && err == nil {
				if why := as.checkDelta(before, n); why != "" {
					deltaBad.Add(1)
					debugf("text delta applied differs from the full comparison: %s", why)
				}
			}
			if buf != nil {
					textBufs.Put(buf)
				}
			as.p.texts.hits.Add(1)
			what := "cached patch"
			if moved {
				as.p.texts.relocs.Add(1)
				what = "relocated patch"
			}
			if profkeys.On {
				profkeys.Count("winstub text: "+what+sizeClass(lo, hi), qpc()-t0)
			}
			if traceOn {
				Trace("text %#x-%#x: %s (bases %#x, %#x from %#x, %#x) %.3fms (err %v)", lo, hi, what, want[0], want[1], bases[0], bases[1], float64(qpc()-t0)/1e6, err)
			}
			return err
		}
		// Patched here, the state may differ from the relocated one: the
		// history goes on as this address space's own (textStore).
		refused = why
		if profkeys.On {
			profkeys.Count("winstub text: relocation refused, "+why, 0)
		}
	}
	journal := textCacheOn && as.histOK
	var orig []byte
	if journal {
		orig = append([]byte(nil), content...)
		as.startJournal()
	}
	t1 := qpc()
	st := as.patchText(content, lo, hi, rel)
	t2 := qpc()
	debugf("text %#x-%#x: %+v unsure ranges %d (fs veneers: %d of %d bytes)", lo, hi, st, len(rel.unsure), as.fcur-stubasm.FSVeneers, stubasm.FSVeneersSize)
	ps, err := as.newPrivate(content)
	if err == nil {
		v := &view{lo: lo, hi: hi, sec: ps.h, prot: protR | protX, priv: ps}
		if err = as.mapView(v); err != nil {
			as.unrefPriv(ps)
		} else {
			as.jotViews(v)
		}
	}
	if journal {
		d, size, why := as.endJournal()
		if err != nil {
			if d != nil {
				d.release()
			}
			as.histOK = false
			return err
		}
		if d == nil && profkeys.On {
			profkeys.Count("winstub text: no delta kept, "+why, 0)
		}
		as.textStore(k, lo, orig, d, size)
	}
	if err != nil {
		return err
	}
	if profkeys.On {
		why := "winstub text: patched, first time"
		if refused != "" {
			why = "winstub text: patched, relocation refused"
		} else if !journal {
			why = "winstub text: patched, cache off"
		}
		profkeys.Count(why+sizeClass(lo, hi), qpc()-t0)
	}
	if traceOn {
		Trace("text %#x-%#x: patch %.3fms (scan %.3fms) section and cache %.3fms %+v", lo, hi, float64(t2-t1)/1e6, float64(as.lastScanNS)/1e6, float64(qpc()-t2)/1e6, st)
	}
	return nil
}

// Unmap implements platform.AddressSpace.Unmap.
func (as *addressSpace) Unmap(addr hostarch.Addr, length uint64) {
	if as.dead.Load() {
		return
	}
	if profkeys.On {
		t0 := qpc()
		defer func() { profkeys.Count("winstub Unmap", qpc()-t0) }()
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	// The memory manager widens an unmap to the gaps between its mappings, up to
	// the end of the address space: the range may span the stub's own views in
	// the guest range (the %fs veneer area, reserved against the guest), which stay.
	// Refusing the whole range instead left stale views behind: a heap shrunk and
	// grown again kept its old pages, which the Sentry no longer wrote to
	// (docs/results/1p-rewrite-heap.md).
	lo, hi := uint64(addr), uint64(addr)+length
	for lo < hi {
		end, next := hi, hi
		i := sort.Search(len(as.views), func(i int) bool { return as.views[i].hi > lo })
		for ; i < len(as.views) && as.views[i].lo < hi; i++ {
			if v := as.views[i]; v.sys {
				end, next = max(lo, v.lo), min(hi, v.hi)
				break
			}
		}
		if end > lo {
			if err := as.removeRange(lo, end); err != nil {
				log.Printf("winstub: Unmap(%#x, %#x) in stub pid %d: %v", lo, end-lo, as.wpid, err)
			}
		}
		lo = next
	}
}

// PreFork implements platform.AddressSpace.PreFork. The child's address space is a
// new stub that the memory manager fills through MapFile; nothing is shared.
func (as *addressSpace) PreFork() {}

// PostFork implements platform.AddressSpace.PostFork.
func (as *addressSpace) PostFork() {}

// PrepareForPtrace implements platform.AddressSpace.PrepareForPtrace. Rewritten
// syscall sites cannot be restored, so ptrace is not supported.
func (as *addressSpace) PrepareForPtrace(ctx context.Context, mm platform.MemoryManager) error {
	return linuxerr.EPERM
}

// UserModifiedGS implements platform.AddressSpace.UserModifiedGS. The trampoline
// uses %gs for the thread environment block.
func (as *addressSpace) UserModifiedGS(ctx context.Context, mm platform.MemoryManager) error {
	return linuxerr.EPERM
}

// Release implements platform.AddressSpace.Release: the stub is kept for the next
// address space if it can be emptied, else terminated.
func (as *addressSpace) Release() {
	as.p.release(as)
}

// kill terminates the stub process.
func (as *addressSpace) kill() {
	if as.released.Swap(true) {
		return
	}
	Trace("as: release")
	unregisterAS(as)
	as.markDead()
	pTerminateProcess.Call(as.h, 0)
	// The debugger goroutine ends within a poll interval of the release. If it
	// does not (a stub stuck in the kernel that cannot be terminated, or a debug
	// event that is never delivered), the address space is abandoned: the process,
	// the goroutine and the handles leak rather than block the task that exits.
	select {
	case <-as.loopDone:
	case <-time.After(10 * time.Second):
		debugf("abandoning stub process %d: its debugger loop did not end", as.wpid)
		return
	}
	Trace("as: process gone")
	as.mu.Lock()
	defer as.mu.Unlock()
	as.tmu.Lock()
	for _, t := range as.slots {
		if t != nil {
			pCloseHandle.Call(t.evReq)
			pCloseHandle.Call(t.evReply)
			if t.hThread != 0 && t.idx != 0 {
				pCloseHandle.Call(t.hThread)
				t.hThread = 0 // a later freeThread must not close it again: the value may be reused
			}
		}
	}
	as.tmu.Unlock()
	for _, p := range as.privs {
		pCloseHandle.Call(p.h)
	}
	as.privs = nil
	pUnmapViewOfFile.Call(uintptr(as.areaView))
	pUnmapViewOfFile.Call(uintptr(as.ctlView))
	if as.fbigView != nil {
		pUnmapViewOfFile.Call(uintptr(as.fbigView))
		pCloseHandle.Call(as.fbigSec)
	}
	pCloseHandle.Call(as.areaSec)
	pCloseHandle.Call(as.ctlSec)
	pCloseHandle.Call(as.hMain)
	pCloseHandle.Call(as.h)
}

// markDead wakes everything waiting on the stub.
func (as *addressSpace) markDead() {
	as.dead.Store(true)
	as.tmu.Lock()
	for _, t := range as.slots {
		if t != nil {
			pSetEvent.Call(t.evReq)
		}
	}
	as.tmu.Unlock()
}

// reserveHoles reserves, through the memory manager, the guest-range addresses
// Windows keeps for itself (KUSER_SHARED_DATA at 0x7FFE0000, one more page below
// 0x7FFEC000 whose position differs per process, and the stub's PEB, TEB and
// stack block at 0x80000000), the way systrap reserves its usertrap table.
func (as *addressSpace) reserveHoles(ctx context.Context, mm platform.MemoryManager) {
	if as.holesDone.Swap(true) {
		return
	}
	for _, h := range []hostarch.AddrRange{
		{Start: holeStart, End: holeEnd},
		{Start: hostarch.Addr(stubasm.WinWindow), End: hostarch.Addr(stubasm.WinWindow + stubasm.WinWindowSize)},
		{Start: hostarch.Addr(stubasm.FSBig), End: hostarch.Addr(stubasm.FSBig + stubasm.FSBigSize)},
	} {
		if h.Start == hostarch.Addr(stubasm.FSBig) && !as.p.fsRewrite {
			continue
		}
		if _, _, err := mm.FindVMAByName(h, holeName); err == nil {
			continue // inherited through fork
		}
		_, err := mm.MMap(ctx, memmap.MMapOpts{
			Force:   true,
			Unmap:   true,
			Fixed:   true,
			Addr:    h.Start,
			Length:  uint64(h.Length()),
			Private: true,
			Name:    holeName,
			Sealed:  true,
		})
		if err != nil {
			debugf("reserving %v for Windows failed: %v", h, err)
		}
	}
}

const (
	holeStart hostarch.Addr = 0x7FFE0000
	// holeEnd also covers the 2 MiB block at 0x80000000 where the kernel puts the
	// PEB, first TEB and stack of a stub created with the low range reserved
	// (create_windows.go), and the 256 KiB after it where a low-box stub's stack
	// goes (appcontainer_windows.go, results 3z).
	holeEnd hostarch.Addr = 0x8024_0000
	holeName                = "[winstub-reserved]"
)

// patchText scans and patches the text content that will be mapped at [lo,hi)
// and handles a syscall instruction that straddles one of its ends: 0x0f ends
// one range, 0x05 starts the next. Whichever range is mapped second turns the
// 0x05 into 0x0b (ud2, the debugger path) so that the pair is never executable.
// The caller holds as.mu.
//
// Text arrives in pieces, in any order, and a piece may begin in the middle of an
// instruction. The decoder needs the real instruction boundaries at the start, so:
//   - a piece mapped above one that is already there starts decoding in the bytes
//     the lower piece ended with (as.tails, at a real boundary when the lower piece
//     was decoded); only sites in the first bytes may still be unsure (zoneContext);
//   - a piece mapped with nothing below it is decoded from its first byte, and the
//     start of the original is kept (as.heads); when the piece below arrives,
//     reseam decodes the seam again and repatches what the guess got wrong.
//
// data are the data ranges of the piece (offsets in it, ADR 0029): they are decoded
// as nops (the kept head and tail bytes too) and no patch touches them.
func (as *addressSpace) patchText(content []byte, lo, hi uint64, ti textInfo) siteStats {
	data := ti.data
	saved := maskData(content, 0, data)
	defer unmaskData(content, 0, data, saved)
	as.jot(mTextData, lo)
	as.jot(mHeads, lo)
	as.jot(mTails, hi)
	as.jot(mTailExact, hi)
	as.jot(mEdges, lo)
	as.jot(mEdges, hi)
	if !ti.empty() {
		as.textData[lo] = ti
	} else {
		delete(as.textData, lo)
	}
	head := content[0] == 0x05
	from := 0
	if head && as.edges[lo].tail0f {
		from = 1 // the 0x05 belongs to a syscall that starts in the range below
	}
	var pre []byte
	exact := false
	if from == 0 {
		pre, exact = as.tails[lo], as.tailExact[lo]
	}
	tailRaw := append([]byte(nil), content[max(0, len(content)-tailKeep):]...)
	if len(pre) == 0 && from == 0 {
		as.heads[lo] = append([]byte(nil), content[:min(len(content), headKeep)]...)
	} else {
		delete(as.heads, lo)
	}
	buf, bufBase := content, lo
	if len(pre) > 0 {
		buf, bufBase = append(append([]byte(nil), pre...), content...), lo-uint64(len(pre))
	}
	zone := 0
	if len(pre) > 0 {
		if !exact {
			zone = zoneContext
		}
	} else if from == 0 {
		zone = zoneNoContext // the range may begin inside an instruction (the piece below may be mapped later)
	}
	// The unsure ranges of the piece, with the head of the piece above if it is
	// there (read before reseam drops it).
	u := ti.unsureCtx(len(pre), len(buf), as.heads[hi])
	// An %fs instruction that starts at the end of this piece and ends in the next
	// is neither piece's to patch: its first byte becomes int3 and the debugger
	// runs it (fsSplit) once the rest is there. In an unsure range (a table may
	// end there) it is left as it is: it faults like any %fs instruction there and
	// fsFault runs it, reading the whole instruction across the pieces.
	stop := len(buf)
	if as.p.fsRewrite && len(ti.starts) == 0 && bytes.IndexByte(buf[max(from, len(buf)-14):], 0x64) >= 0 { // DIAGNOSTIC: no split in lazy anonymous text
		if p := splitFSAt(buf, as.p.scans.scan(buf, from, true, u.stops(len(buf))).end15); p >= 0 { // (patchCode finds the scan in the cache)
			stop = p
		}
	}
	var splitBytes []byte
	if stop < len(buf) {
		splitBytes = append([]byte(nil), buf[stop:]...)
	}
	st, scan := as.patchCode(buf, bufBase, from, len(pre), zone, stop, keepData(len(pre), data, nil), u)
	if splitBytes != nil && u.contains(stop) {
		debugf("%%fs instruction split at the end of %#x in an unsure range: left as it is", hi)
	} else if splitBytes != nil {
		buf[stop] = 0xCC
		as.fsSplit[bufBase+uint64(stop)] = splitBytes
		as.jot(mFSSplit, bufBase+uint64(stop))
		debugf("%%fs instruction split at the end of %#x: starts at %#x", hi, bufBase+uint64(stop))
	}
	if len(pre) > 0 {
		copy(content, buf[len(pre):])
	}
	// The bytes the next piece decodes from: from the last instruction boundary at
	// least 16 bytes before the end if the decoder knows one, else the last bytes.
	tail0f := scan.tail0f
	if ti.walked && !u.inReach(len(buf)-1, len(buf)) {
		tail0f = false // (a 0x0f that no reached instruction starts is data)
	}
	tail, tailOK := tailRaw, false
	for _, b := range scan.tailB { // (descending)
		if c := b - len(pre) - (len(content) - len(tailRaw)); c >= 0 && len(tailRaw)-c >= 16 {
			tail, tailOK = tailRaw[c:], true
			break
		}
	}
	as.tails[hi], as.tailExact[hi] = tail, tailOK
	debugf("edges at %#x: head05 %v from %d tail0f %v", lo, head, from, scan.tail0f)
	lowE, highE := as.edges[lo], as.edges[hi]
	if head && lowE.tail0f {
		content[0] = 0x0B
		as.ud2Sites[lo-1] = true
		as.jot(mUD2, lo-1)
	}
	lowE.head05 = head
	highE.tail0f = tail0f
	as.edges[lo], as.edges[hi] = lowE, highE
	// The piece above was mapped first: decode the seam again. (Text that was cut by an
	// unmap has no kept start; a syscall across such a seam is handled by fixHead.)
	if h := as.heads[hi]; h != nil {
		if as.reseam(hi, h, tail, tailOK, tail0f && highE.head05) {
			highE.head05 = false
			as.edges[hi] = highE
		}
	}
	if tail0f && highE.head05 {
		if as.jr != nil {
			as.jr.inPlace = true // (fixHead patches in place what the relocation records do not describe)
		}
		if as.fixHead(hi) {
			as.ud2Sites[hi-1] = true
			as.jot(mUD2, hi-1)
			highE.head05 = false
			as.edges[hi] = highE
		}
	}
	return st
}

const (
	headKeep = 576 // bytes of a piece's original start kept for reseam
	tailKeep = 128 // bytes of a piece's original end kept for the piece above
)

// edge records, for an address where two ranges meet, what the range ending
// there ends with (tail0f) and the range starting there begins with (head05).
type edge struct{ tail0f, head05 bool }

// reseam repatches the start of the piece mapped at lo, which was patched before the
// piece below it (ending in tail) was known, so decoded from a guess at where its
// first instruction begins. It decodes the seam again with the real bytes below, finds
// where the guessed instruction boundaries (orig decoded from its first byte, as
// patchText did) stop differing from the real ones, puts the original bytes back over
// every patch that touches the part before that point, and patches that part again
// from the real decoding. straddle: a syscall begins in the last byte below (0x0f) and
// ends in the first byte of the piece (0x05); that byte becomes 0x0b. It reports
// whether that byte was handled. The caller holds as.mu.
func (as *addressSpace) reseam(lo uint64, orig, tail []byte, exact, straddle bool) bool {
	delete(as.heads, lo)
	as.jot(mHeads, lo)
	n := len(orig)
	// The real boundaries and the guessed ones, as offsets in the piece.
	// The decoders force the boundaries of the unsure ranges as patchText did.
	ti := as.textData[lo]
	real := map[int]bool{}
	pb := append(append([]byte(nil), tail...), orig...)
	for _, x := range decodeRange(pb, 0, len(pb), nil, ti.unsureCtx(len(tail), 0, nil).stops(len(pb))) {
		if x.off >= len(tail) {
			real[x.off-len(tail)] = true
		}
	}
	guess := map[int]bool{}
	for _, x := range decodeRange(orig, 0, n, nil, ti.unsureCtx(0, 0, nil).stops(n)) {
		guess[x.off] = true
	}
	last := -1 // the last offset where the two disagree
	for p := 0; p < n-32; p++ {
		if real[p] != guess[p] {
			last = p
		}
	}
	if last < 0 {
		return false // the same instructions: nothing was wrong
	}
	end := -1 // the first boundary after the last disagreement
	for p := last + 1; p < n-32; p++ {
		if guess[p] {
			end = p
			break
		}
	}
	if end < 0 {
		debugf("reseam %#x: the decodings never agree in %d bytes", lo, n)
		return false
	}
	v := as.findView(lo)
	if v == nil || v.priv == nil || v.raw || v.hi < lo+uint64(n) {
		debugf("reseam %#x: the piece is not in one private view", lo)
		return false
	}
	cur, ok := as.readStub(lo, n)
	if !ok {
		return false
	}
	// The kept bytes have the piece's data as nops (patchText): so do these.
	data := ti.data
	raw := append([]byte(nil), cur...)
	maskData(cur, 0, data)
	// Patches are the bytes that differ from the original: runs of them. Every run
	// that touches [0,end) goes back to the original in full, and everything up to its
	// end is patched again.
	type run struct{ lo, hi int }
	var runs []run
	for i := 0; i < n; i++ {
		if cur[i] != orig[i] {
			j := i
			for j < n && cur[j] != orig[j] {
				j++
			}
			runs = append(runs, run{i, j})
			i = j
		}
	}
	for changed := true; changed; {
		changed = false
		for _, r := range runs {
			if r.lo < end && r.hi > end {
				end, changed = r.hi, true
			}
		}
	}
	if end+64 > n {
		debugf("reseam %#x: the repatched part (%d bytes) reaches the end of the kept bytes", lo, end)
		return false
	}
	var keep []rng
	for _, r := range runs {
		if r.lo >= end {
			keep = append(keep, rng{uint64(len(tail) + r.lo), uint64(len(tail) + r.hi)})
		}
	}
	as.purgeSites(lo, lo+uint64(end))
	if !ti.empty() {
		as.textData[lo] = ti // (the piece stays)
		as.jot(mTextData, lo)
	}
	buf := append(append([]byte(nil), tail...), orig...)
	zone := 0
	if !exact {
		zone = zoneContext
	}
	rst, _ := as.patchCode(buf, lo-uint64(len(tail)), 0, len(tail), zone, len(tail)+end, keepData(len(tail), data, keep), ti.unsureCtx(len(tail), len(tail)+int(v.hi-lo), nil))
	debugf("reseam %#x: tail % x | head % x | patched %+v exact %v", lo, tail[max(0, len(tail)-16):], orig[:24], rst, exact)
	fix := append([]byte(nil), buf[len(tail):len(tail)+end]...)
	for _, r := range data {
		if int(r.lo) < end {
			copy(fix[r.lo:min(int(r.hi), end)], raw[r.lo:])
		}
	}
	if straddle {
		fix[0] = 0x0B
		as.ud2Sites[lo-1] = true
		as.jot(mUD2, lo-1)
	}
	if err := as.writeText(v, lo, fix); err != nil {
		debugf("reseam %#x: %v", lo, err)
		return straddle
	}
	debugf("reseam %#x: the first %d bytes were decoded wrongly (disagreement up to %d); patched again", lo, end, last)
	return straddle
}

// fixHead handles the range mapped at a whose first byte (0x05) completes a
// syscall instruction that starts in the range below, which was mapped later:
// the first byte becomes 0x0b (ud2) and, because the sweep over the range began
// at the wrong offset, the rest is scanned again from offset 1 and the private
// text updated in place.
func (as *addressSpace) fixHead(a uint64) bool {
	v := as.findView(a)
	if v == nil || v.priv == nil || v.raw || v.lo != a {
		return false
	}
	buf, ok := as.readStub(v.lo, int(v.hi-v.lo))
	if !ok {
		return false
	}
	orig := append([]byte(nil), buf...)
	ti := as.textData[a]
	data := ti.data
	saved := maskData(buf, 0, data)
	as.patchCode(buf, v.lo, 1, 0, 0, len(buf), keepData(0, data, nil), ti.unsureCtx(0, len(buf), nil))
	unmaskData(buf, 0, data, saved)
	buf[0] = 0x0B
	if err := as.ownPriv(v); err != nil {
		debugf("fixHead: %v", err)
		return false
	}
	as.jotViews(v)
	off := v.off
	base := off &^ 0xFFFF
	n := off - base + uint64(len(buf))
	m, err := call(pMapViewOfFile, v.priv.h, fileMapWrite, uintptr(base>>32), uintptr(base&0xFFFFFFFF), uintptr(n))
	if err != nil {
		debugf("fixHead: %v", err)
		return false
	}
	dst := unsafe.Slice((*byte)(ptr(m+uintptr(off-base))), len(buf))
	for i := range buf {
		if buf[i] != orig[i] {
			dst[i] = buf[i]
		}
	}
	pUnmapViewOfFile.Call(m)
	return true
}

// writeText overwrites text that is mapped at addr in the private view v.
func (as *addressSpace) writeText(v *view, addr uint64, b []byte) error {
	if err := as.ownPriv(v); err != nil {
		return err
	}
	as.jotViews(v)
	off := v.off + (addr - v.lo)
	base := off &^ 0xFFFF
	m, err := call(pMapViewOfFile, v.priv.h, fileMapWrite, uintptr(base>>32), uintptr(base&0xFFFFFFFF), uintptr(off-base+uint64(len(b))))
	if err != nil {
		return err
	}
	copy(unsafe.Slice((*byte)(ptr(m+uintptr(off-base))), len(b)), b)
	pUnmapViewOfFile.Call(m)
	return nil
}

// viewDesc describes the view at a for the trace.
func (as *addressSpace) viewDesc(a uint64) string {
	as.mu.Lock()
	defer as.mu.Unlock()
	v := as.findView(a)
	if v == nil {
		return "unmapped"
	}
	return fmt.Sprintf("view %#x-%#x prot %d priv %v", v.lo, v.hi, v.prot, v.priv != nil)
}

// mapped reports whether a lies in a view (to tell SEGV_ACCERR from SEGV_MAPERR).
func (as *addressSpace) mapped(a uint64) bool {
	as.mu.Lock()
	defer as.mu.Unlock()
	return as.findView(a) != nil
}

// restartTarget translates the instruction pointer the Sentry hands back (see
// patchImm and patchReloc).
func (as *addressSpace) restartTarget(rip uint64) uint64 {
	as.mu.Lock()
	defer as.mu.Unlock()
	if t, ok := as.restartAt[rip]; ok {
		return t
	}
	return rip
}

func (as *addressSpace) isUD2Site(a uint64) bool {
	as.mu.Lock()
	defer as.mu.Unlock()
	return as.ud2Sites[a]
}

// purgeSites forgets what was recorded about the patched text in [lo,hi): the
// addresses the Sentry may hand back inside patched windows (restartAt), the
// unpatched sites, and the saved last bytes of the pieces ending there. They would
// redirect or mis-decode whatever is mapped there next. (The slot and veneer
// caches stay: they are keyed by the content.)
func (as *addressSpace) purgeSites(lo, hi uint64) bool {
	n := len(as.restartAt) + len(as.ud2Sites) + len(as.fsUD2) + len(as.fsSplit) + len(as.tails) + len(as.heads) + len(as.textData)
	for k := range as.restartAt {
		if k >= lo && k < hi {
			delete(as.restartAt, k)
			as.jot(mRestart, k)
		}
	}
	for k := range as.ud2Sites {
		if k >= lo && k < hi {
			delete(as.ud2Sites, k)
			as.jot(mUD2, k)
		}
	}
	for k := range as.fsUD2 {
		if k >= lo && k < hi {
			delete(as.fsUD2, k)
			delete(as.fsWhy, k)
			as.jot(mFSUD2, k)
			as.jot(mFSWhy, k)
			delete(as.fsHits, k)
		}
	}
	for k := range as.fsSplit {
		if k >= lo && k < hi {
			delete(as.fsSplit, k)
			as.jot(mFSSplit, k)
		}
	}
	for k := range as.tails {
		if k > lo && k <= hi {
			delete(as.tails, k)
			delete(as.tailExact, k)
			as.jot(mTails, k)
			as.jot(mTailExact, k)
		}
	}
	for k := range as.heads {
		if k >= lo && k < hi {
			delete(as.heads, k)
			as.jot(mHeads, k)
		}
	}
	for k := range as.textData {
		if k >= lo && k < hi {
			delete(as.textData, k)
			as.jot(mTextData, k)
		}
	}
	i, old := 0, as.jrOld(false)
	as.relAt = slices.DeleteFunc(as.relAt, func(r relRec) bool {
		i++
		if r.at >= lo && r.at < hi {
			as.jotGone(false, i-1 >= old, r.at)
			return true
		}
		return false
	})
	i, old = 0, as.jrOld(true)
	as.shared = slices.DeleteFunc(as.shared, func(r sharedRec) bool {
		i++
		if r.w0 >= lo && r.w0 < hi {
			as.jotGone(true, i-1 >= old, r.w0)
			return true
		}
		return false
	})
	return n != len(as.restartAt)+len(as.ud2Sites)+len(as.fsUD2)+len(as.fsSplit)+len(as.tails)+len(as.heads)+len(as.textData)
}

// sizeClass names the size class of a text piece in the counters: relocation
// (bigText) once applied only to large pieces.
func sizeClass(lo, hi uint64) string {
	if hi-lo >= bigText {
		return ", 64 KiB and up"
	}
	return ", under 64 KiB"
}
