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

// gvisor-windows: the data in executable file mappings, for platforms that patch
// the code they map (ADR 0029, docs/results/2w-java-dynstr-patching.md).

package mm

import (
	"container/list"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
	"io"
	"slices"
	"sort"
	"sync"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm/elfdata"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// TextDataHints makes MMap find, for an executable mapping of an ELF file, the
// parts of the file that its executable segments hold as data (headers, symbol
// and string tables, relocations, read-only data), and hand them to an address
// space that implements platform.TextDataMapper with each mapping. Set by the
// platforms that patch code (winstub).
var TextDataHints bool

// textDataKey identifies a file's content for textDataCache: the same library is
// mapped again by every process.
type textDataKey struct {
	devMajor, devMinor uint32
	ino, size          uint64
	mtimeSec           int64
	mtimeNsec          uint32
}

const (
	// textDataCacheBytes bounds the cost of the files textDataCache remembers: an
	// Android zygote maps ~330 oat files, far more than a count of files could hold
	// without the big ones (an oat file has 10^4 to 10^5 ranges) filling memory.
	textDataCacheBytes = 64 << 20
	// textDataCacheMax is a backstop on the number of files.
	textDataCacheMax = 4096
)

// textDataCache remembers the text data of the files mapped (least recently used
// out). A nil result is not stored: it costs nothing to find again, and it would
// take a place that a file with ranges needs.
var textDataCache = textDataLRU{budget: textDataCacheBytes, max: textDataCacheMax}

type textDataLRU struct {
	budget int64 // bound on the sum of the costs of the entries
	max    int   // bound on the number of entries

	mu    sync.Mutex
	m     map[textDataKey]*list.Element
	lru   list.List // of *textDataEntry, most recent first
	bytes int64     // the sum of the costs of the entries
}

type textDataEntry struct {
	key  textDataKey
	td   *memmap.TextData
	cost int64
}

// textDataCost approximates what td holds: its ranges, and the per-piece memos that
// the platform makes from them (16 bytes a range, the memos about as much again).
func textDataCost(td *memmap.TextData) int64 {
	return int64(32*(len(td.Ranges)+len(td.FSUnsure)) + 256)
}

func (c *textDataLRU) get(k textDataKey) (td *memmap.TextData, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if !ok {
		if profkeys.On {
			profkeys.Count("mm: text data cache, miss", 0)
		}
		return nil, false
	}
	c.lru.MoveToFront(e)
	if profkeys.On {
		profkeys.Count("mm: text data cache, hit", 0)
	}
	return e.Value.(*textDataEntry).td, true
}

func (c *textDataLRU) put(k textDataKey, td *memmap.TextData) {
	if td == nil {
		return
	}
	cost := textDataCost(td)
	if cost > c.budget {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[textDataKey]*list.Element{}
	}
	if e, ok := c.m[k]; ok {
		c.lru.MoveToFront(e)
		return
	}
	c.m[k] = c.lru.PushFront(&textDataEntry{k, td, cost})
	c.bytes += cost
	for c.bytes > c.budget || c.lru.Len() > c.max {
		old := c.lru.Back()
		ent := old.Value.(*textDataEntry)
		c.lru.Remove(old)
		delete(c.m, ent.key)
		c.bytes -= ent.cost
		if profkeys.On {
			profkeys.Count("mm: text data cache, evicted", 0)
		}
	}
}

func cachedTextData(k textDataKey) (td *memmap.TextData, ok bool) { return textDataCache.get(k) }

func storeTextData(k textDataKey, td *memmap.TextData) { textDataCache.put(k, td) }

// fileIdentity stats fd: its identity (device, inode, size, modification time), its
// size, and whether the identity is complete (the file system reports the inode and
// the time). ok is false if the size is not known.
func fileIdentity(ctx context.Context, fd *vfs.FileDescription) (k fileKey, size uint64, complete, ok bool) {
	const need = linux.STATX_SIZE | linux.STATX_INO | linux.STATX_MTIME
	st, err := fd.Stat(ctx, vfs.StatOptions{Mask: need})
	if err != nil || st.Mask&linux.STATX_SIZE == 0 {
		return fileKey{}, 0, false, false
	}
	k = fileKey{st.DevMajor, st.DevMinor, st.Ino, st.Size, st.Mtime.Sec, st.Mtime.Nsec}
	return k, st.Size, st.Mask&need == need, true
}

// textDataOf returns the data ranges of the ELF file behind id, or nil. The result
// is remembered by the file's identity (device, inode, size, modification time):
// finding it reads parts of the file.
func textDataOf(ctx context.Context, id memmap.MappingIdentity) *memmap.TextData {
	fd, ok := id.(*vfs.FileDescription)
	if !ok {
		return nil
	}
	key, size, cacheable, ok := fileIdentity(ctx, fd)
	if !ok {
		return nil
	}
	if cacheable {
		if td, ok := cachedTextData(key); ok {
			return td
		}
	}
	td := ELFTextData(fdReader{ctx, fd}, int64(size))
	if td != nil && profkeys.On {
		// (probe only: the file's name and sections, to place %gs sites)
		td.ProbeName = id.MappedName(ctx)
		for _, s := range elfdata.ProbeSections(fdReader{ctx, fd}, int64(size)) {
			td.ProbeSecs = append(td.ProbeSecs, memmap.ProbeSection{Name: s.Name, Off: s.Off, Size: s.Size, Exec: s.Exec})
		}
	}
	if cacheable {
		storeTextData(key, td)
	}
	return td
}

// ELFTextData returns the text data of the ELF image r, or nil if there is nothing
// to report. MMap finds it for files; an ELF image that is not a file (the vDSO)
// passes it in memmap.MMapOpts.TextData, or its headers, symbol and string tables are
// scanned as code: their 0x65 bytes decode as %gs instructions, and a rewrite of
// them corrupts the tables (ADR 0086).
func ELFTextData(r io.ReaderAt, size int64) *memmap.TextData {
	data, unsure, lazy := elfdata.Analyze(r, size)
	if !lazy {
		// The gaps of an ART oat file (padding and method headers between the methods)
		// lie inside its .text: they are added after the data ranges, which refuse
		// to overlap code (ADR 0086).
		data = elfdata.Union(data, elfdata.OatGaps(r, size))
	}
	td := &memmap.TextData{Ranges: mappableRanges(data), FSUnsure: mappableRanges(unsure), Lazy: lazy}
	if !lazy {
		td.TLSSlots = elfdata.TLSSlots(r, size)
		td.SelfHash = selfHashOf(r, size)
	}
	if td.Ranges == nil && td.FSUnsure == nil && td.TLSSlots == nil && td.SelfHash == nil && !lazy {
		return nil
	}
	return td
}

// selfHashOf returns the BoringCrypto module of the file r, in the form of memmap.
func selfHashOf(r io.ReaderAt, size int64) *memmap.SelfHash {
	sh := elfdata.SelfHashOf(r, size)
	if sh == nil {
		return nil
	}
	return &memmap.SelfHash{
		TextOff: sh.TextOff, TextLen: sh.TextLen,
		RodataOff: sh.RodataOff, RodataLen: sh.RodataLen, Rodata: sh.Rodata,
		HashOff: sh.HashOff, Sum: sh.Sum,
	}
}

func mappableRanges(rs []elfdata.Range) []memmap.MappableRange {
	var out []memmap.MappableRange
	if len(rs) > 16 {
		out = make([]memmap.MappableRange, 0, len(rs))
	}
	for _, r := range rs {
		out = append(out, memmap.MappableRange{Start: r.Start, End: r.End})
	}
	return out
}

type fdReader struct {
	ctx context.Context
	fd  *vfs.FileDescription
}

// ReadAt implements io.ReaderAt.ReadAt.
func (r fdReader) ReadAt(b []byte, off int64) (int, error) {
	n := 0
	for n < len(b) {
		m, err := r.fd.PRead(r.ctx, usermem.BytesIOSequence(b[n:]), off+int64(n), vfs.ReadOptions{})
		n += int(m)
		if err != nil {
			return n, err
		}
		if m == 0 {
			return n, io.EOF
		}
	}
	return n, nil
}

// execRoute is how mapFileLocked hands a mapping to the platform.
type execRoute int

const (
	routeMapFile   execRoute = iota // MapFile
	routeUnpatched                  // platform.UnpatchedMapper (ADR 0049)
	routeLazy                       // platform.LazyTextMapper (ADR 0047)
	routeText                       // platform.TextDataMapper with the data ranges (ADR 0029)
)

// execRouteOf picks the route of a mapping with permission exec. In a translated
// address space (ADR 0049) nothing is patched lazily: every executable mapping
// but the translator's own stays byte-exact, and the translator's text is
// patched when it is mapped, as in a normal process without lazy patching.
//
// A shared mapping (MAP_SHARED) runs unpatched, as the shared memory itself (ADR
// 0059): another mapping of the same memory may write it at any time, as a JIT's
// W^X double mapping does, and a patched copy would run stale code.
func execRouteOf(exec, translated, translatorText, anon, shared bool, td *memmap.TextData) execRoute {
	switch {
	case !exec:
		return routeMapFile
	case translated && !translatorText:
		return routeUnpatched
	case shared:
		return routeUnpatched
	case !translated && td != nil && td.Lazy:
		// A page that runs is patched whole, data in it too (the data ranges are
		// empty), as in anonymous memory.
		return routeLazy
	case td != nil:
		return routeText
	case !translated && anon:
		return routeLazy
	}
	return routeMapFile
}

// contentOf returns v's Mappable as a memmap.ContentIdentity, for an executable vma
// (a file's text without data ranges, a modern toolchain's, takes MapFile's route
// too, and is the biggest: ClickHouse's own). Data mappings keep merging as before.
func contentOf(v *vma) memmap.ContentIdentity {
	if !v.effectivePerms.Execute {
		return nil
	}
	c, _ := v.mappable.(memmap.ContentIdentity)
	return c
}

// textSourceOf says where the bytes of the part ar of the pma at pseg come from
// (ADR 0066): the file's content, for a file-owned pma only. A copy-on-write break
// keeps the pma's content (it only sets private), so private pages are excluded
// here. And only pages of the Sentry's memory file: a host-backed translation
// (gofer's mmapFile) would hold pages the Sentry does not own. Built per call, from
// the pma segment.
func (mm *MemoryManager) textSourceOf(pseg pmaIterator, ar hostarch.AddrRange) platform.TextSource {
	pma := pseg.ValuePtr()
	var probe platform.TextSource
	if pma.textData != nil && pma.textData.ProbeName != "" {
		probe.Probe, probe.ProbeOff = pma.textData, pma.textOff+uint64(ar.Start-pseg.Start())
	}
	if pma.private || pma.content == nil || pma.file != memmap.File(mm.mf) {
		return probe
	}
	id, gen := pma.content.ContentID()
	if id == 0 || gen == nil {
		return probe
	}
	return platform.TextSource{ID: id, Gen: gen, Off: pma.textOff + uint64(ar.Start-pseg.Start()), Probe: probe.Probe, ProbeOff: probe.ProbeOff}
}

// mapFileLocked maps the part ar of the pma at pseg into mm.as, by the route of
// execRouteOf when the address space takes it, else with MapFile.
//
// +checklocksread:mm.activeMu
func (mm *MemoryManager) mapFileLocked(pseg pmaIterator, ar hostarch.AddrRange, perms hostarch.AccessType, precommit bool) error {
	pma := pseg.ValuePtr()
	fr := pseg.fileRangeOf(ar)
	// A pma of a MAP_SHARED vma is neither private memory nor copy-on-write. Only the
	// memory file's pages can be mapped as they are; another file's shared mapping is
	// a copy in any case and keeps its route.
	shared := !pma.private && !pma.needCOW && pma.file == memmap.File(mm.mf)
	switch execRouteOf(perms.Execute, mm.translated, pma.translatorText, pma.anon, shared, pma.textData) {
	case routeUnpatched:
		if um, ok := mm.as.(platform.UnpatchedMapper); ok {
			return um.MapFileUnpatched(ar.Start, pma.file, fr, perms, precommit)
		}
	case routeLazy:
		if lm, ok := mm.as.(platform.LazyTextMapper); ok {
			// A file's code is told from its data by the flow of what runs; anonymous
			// memory has no such file bytes to follow.
			return lm.MapFileLazy(ar.Start, pma.file, fr, perms, precommit, pma.textData != nil && pma.textData.Lazy)
		}
	case routeText:
		if tm, ok := mm.as.(platform.TextDataMapper); ok {
			// Not part of a piece (mapTextPieceLocked refused it): this part alone.
			off := pma.textOff + uint64(ar.Start-pseg.Start())
			data, unsure, tls, memo := textArgs(ar, pma.textData, off)
			if profkeys.On {
				profkeys.Count("mm text pieces: a piece smaller than its mapping", int64(ar.Length()))
			}
			// The pages of a file-owned pma are the file's content (ADR 0066).
			src := mm.textSourceOf(pseg, ar)
			src.TD, src.TDOff = pma.textData, off
			if data != nil || unsure != nil || tls != nil || src.ID != 0 || memo {
				return tm.MapFileText(ar.Start, []platform.TextPart{{AR: ar, File: pma.file, FR: fr}}, perms, precommit, data, unsure, tls, src)
			}
		}
	}
	// Executable file text with no data ranges (no TextData) is patched by MapFile,
	// the same as MapFileText with none; the latter carries the source (ADR 0066).
	if perms.Execute && pma.content != nil {
		if tm, ok := mm.as.(platform.TextDataMapper); ok {
			if src := mm.textSourceOf(pseg, ar); src.ID != 0 {
				return tm.MapFileText(ar.Start, []platform.TextPart{{AR: ar, File: pma.file, FR: fr}}, perms, precommit, nil, nil, nil, src)
			}
		}
	}
	return mm.as.MapFile(ar.Start, pma.file, fr, perms, precommit)
}

// textArgs returns the data ranges, the unsure ranges and the TLS slots of text data
// td for the piece ar, whose first byte is the Mappable offset lo. Data and unsure
// ranges are clipped to the piece; the slots lie in the GOT, outside the text, and
// are not. If the platform has memoized the piece's ranges (td.MemoGet: a long list,
// an oat file's), they are not converted again and data and unsure are nil: memo is
// true.
func textArgs(ar hostarch.AddrRange, td *memmap.TextData, lo uint64) (data, unsure []hostarch.AddrRange, tls []hostarch.Addr, memo bool) {
	hi := lo + uint64(ar.Length())
	in := func(rs []memmap.MappableRange) []hostarch.AddrRange {
		var out []hostarch.AddrRange
		for _, r := range rs {
			if s, e := max(r.Start, lo), min(r.End, hi); s < e {
				out = append(out, hostarch.AddrRange{Start: ar.Start + hostarch.Addr(s-lo), End: ar.Start + hostarch.Addr(e-lo)})
			}
		}
		return out
	}
	for _, s := range td.TLSSlots {
		if d := int64(s) - int64(lo); d >= 0 || uint64(-d) <= uint64(ar.Start) {
			tls = append(tls, hostarch.Addr(int64(ar.Start)+d))
		}
	}
	if _, ok := td.MemoGet(lo, uint64(ar.Length())); ok {
		if profkeys.On {
			profkeys.Count("mm text data: ranges not converted, the platform has them", 0)
		}
		return nil, nil, tls, true
	}
	return in(td.Ranges), in(td.FSUnsure), tls, false
}

// textPieceMaxLen bounds a piece, as singleMapThreshold bounds a MapFile call.
const textPieceMaxLen = 1 << 30

// textMemberPerms returns the permissions pma is mapped with, and whether it is
// part of a routeText piece: executable, not writable, of a file with text data.
func (mm *MemoryManager) textMemberPerms(pma *pma) (hostarch.AccessType, bool) {
	perms := pma.effectivePerms
	if pma.needCOW {
		perms.Write = false
	}
	if !perms.Execute || perms.Write {
		return perms, false
	}
	shared := !pma.private && !pma.needCOW && pma.file == memmap.File(mm.mf)
	route := execRouteOf(true, mm.translated, pma.translatorText, pma.anon, shared, pma.textData)
	// File text without text data takes MapFile's route but is patched the same way
	// and carries its source (ADR 0066): it is a piece too.
	return perms, route == routeText || (route == routeMapFile && pma.content != nil)
}

// textNeighbors says whether the pma at prev, which ends where next starts, and
// next are parts of one piece: one file mapping, their Mappable offsets continuous.
func (mm *MemoryManager) textNeighbors(prev, next pmaIterator, perms hostarch.AccessType) bool {
	if !prev.Ok() || !next.Ok() || prev.End() != next.Start() {
		return false
	}
	p, n := prev.ValuePtr(), next.ValuePtr()
	np, ok := mm.textMemberPerms(p)
	nn, ok2 := mm.textMemberPerms(n)
	return ok && ok2 && np == perms && nn == perms && p.textData == n.textData && p.content == n.content &&
		p.translatorText == n.translatorText && p.textOff+uint64(prev.Range().Length()) == n.textOff
}

// mapTextPieceLocked maps the text piece the pma at pseg is part of, as one
// MapFileText call (ADR 0069): the run of adjacent pmas of the same mapping around
// pseg, which is the whole vma once the pmas of all of it exist (getPMAsForMapLocked).
// It returns where the piece ends; ok is false if pseg is not part of a piece.
//
// The pmas of a piece may differ: file-owned pages from different page cache
// segments, and private pages (a copy-on-write break) among them. Each is a part,
// from its own pages; the source (ADR 0066) is the file's only if every part is
// file-owned.
//
// +checklocksread:mm.activeMu
func (mm *MemoryManager) mapTextPieceLocked(pseg pmaIterator, precommit bool) (end hostarch.Addr, ok bool, err error) {
	tm, isTM := mm.as.(platform.TextDataMapper)
	if !isTM {
		return 0, false, nil
	}
	perms, member := mm.textMemberPerms(pseg.ValuePtr())
	if !member {
		return 0, false, nil
	}
	first, last := pseg, pseg
	for {
		prev := first.PrevSegment()
		if !mm.textNeighbors(prev, first, perms) {
			break
		}
		first = prev
	}
	for {
		next := last.NextSegment()
		if !mm.textNeighbors(last, next, perms) {
			break
		}
		last = next
	}
	piece := hostarch.AddrRange{Start: first.Start(), End: last.End()}
	if piece.Length() > textPieceMaxLen {
		return 0, false, nil
	}
	var parts []platform.TextPart
	fileOwned := true
	for seg := first; ; seg = seg.NextSegment() {
		parts = append(parts, platform.TextPart{AR: seg.Range(), File: seg.ValuePtr().file, FR: seg.fileRangeOf(seg.Range())})
		if mm.textSourceOf(seg, seg.Range()).ID == 0 {
			fileOwned = false
		}
		if seg == last {
			break
		}
	}
	var src platform.TextSource
	if fileOwned {
		src = mm.textSourceOf(first, first.Range())
	} else if p := mm.textSourceOf(first, first.Range()); p.Probe != nil {
		src.Probe, src.ProbeOff = p.Probe, p.ProbeOff
	}
	pma := first.ValuePtr()
	var data, unsure []hostarch.AddrRange
	var tls []hostarch.Addr
	if pma.textData != nil {
		data, unsure, tls, _ = textArgs(piece, pma.textData, pma.textOff)
		src.TD, src.TDOff = pma.textData, pma.textOff
	}
	mm.textPieces.add(piece)
	if err := tm.MapFileText(piece.Start, parts, perms, precommit, data, unsure, tls, src); err != nil {
		mm.textPieces.remove(piece)
		return 0, false, err
	}
	if pma.textData != nil && pma.textData.SelfHash != nil {
		mm.selfHashMapped(piece, pma.textData.SelfHash, pma.textOff)
	}
	return piece.End, true, nil
}

// textPieceVMA says whether faults in vma are mapped as a text piece: its vma is
// the piece, so the pmas of all of it are wanted before any of it is mapped.
func (mm *MemoryManager) textPieceVMA(vma *vma) bool {
	if mm.as == nil || vma.mappable == nil || vma.effectivePerms.Write {
		return false
	}
	if _, ok := mm.as.(platform.TextDataMapper); !ok {
		return false
	}
	switch execRouteOf(vma.effectivePerms.Execute, mm.translated, vma.translatorText, false, !vma.private, vma.textData) {
	case routeText:
		return true
	case routeMapFile:
		// File text without text data, if the file names its content (as the pmas' content).
		return contentOf(vma) != nil
	}
	return false
}

// getPMAsForMapLocked is getPMAsLocked for a caller that maps the pmas into mm.as
// next. For the vma of a text piece (ADR 0069) it also gets the pmas of the rest of
// the vma, as the fault would, so that the piece is mapped whole; failing to is no
// failure of the fault, the piece is then the pmas there are. The pmaIterator
// returned is that of ar.Start; pend, when the pmas of ar exist, is a gap at or
// after ar.End.
//
// Preconditions: those of getPMAsLocked.
//
// +checklocksread:mm.mappingMu
// +checklocks:mm.activeMu
func (mm *MemoryManager) getPMAsForMapLocked(ctx context.Context, vseg vmaIterator, ar hostarch.AddrRange, at hostarch.AccessType, callerIndirectCommit bool) (pmaIterator, pmaGapIterator, error) {
	pseg, pend, err := mm.getPMAsLocked(ctx, vseg, ar, at, callerIndirectCommit, false /* forPin */)
	if err != nil || !pseg.Ok() || !mm.textPieceVMA(vseg.ValuePtr()) {
		return pseg, pend, err
	}
	whole := vseg.Range()
	if whole.Length() > textPieceMaxLen {
		return pseg, pend, err
	}
	mm.getPMAsLocked(ctx, vseg, whole, at, callerIndirectCommit, false /* forPin */)
	// (the iterators may be invalidated)
	return mm.pmas.LowerBoundSegment(ar.Start.RoundDown()), mm.pmas.LowerBoundGap(ar.End), nil
}

// textPieces are the ranges of the text pieces mapped into an address space.
type textPieces struct {
	mu sync.Mutex
	rs []hostarch.AddrRange // sorted by start, disjoint
}

// overlapping returns the indexes [i, j) of the pieces that overlap ar.
func (t *textPieces) overlapping(ar hostarch.AddrRange) (i, j int) {
	i = sort.Search(len(t.rs), func(k int) bool { return t.rs[k].End > ar.Start })
	for j = i; j < len(t.rs) && t.rs[j].Start < ar.End; j++ {
	}
	return i, j
}

// add records the piece ar, replacing what it overlaps (the platform does).
func (t *textPieces) add(ar hostarch.AddrRange) {
	t.mu.Lock()
	defer t.mu.Unlock()
	i, j := t.overlapping(ar)
	t.rs = slices.Replace(t.rs, i, j, ar)
}

// remove forgets the pieces ar overlaps.
func (t *textPieces) remove(ar hostarch.AddrRange) {
	t.mu.Lock()
	defer t.mu.Unlock()
	i, j := t.overlapping(ar)
	t.rs = slices.Delete(t.rs, i, j)
}

// widen returns ar extended to the whole of each piece it overlaps, and forgets
// them: the range is about to be unmapped.
func (t *textPieces) widen(ar hostarch.AddrRange) hostarch.AddrRange {
	t.mu.Lock()
	defer t.mu.Unlock()
	i, j := t.overlapping(ar)
	if i == j {
		return ar
	}
	out := hostarch.AddrRange{Start: min(ar.Start, t.rs[i].Start), End: max(ar.End, t.rs[j-1].End)}
	t.rs = slices.Delete(t.rs, i, j)
	return out
}
