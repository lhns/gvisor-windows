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

// textDataCacheSize bounds the files textDataCache remembers (least recently used out).
const textDataCacheSize = 256

var textDataCache struct {
	mu  sync.Mutex
	m   map[textDataKey]*list.Element
	lru list.List // of *textDataEntry, most recent first
}

type textDataEntry struct {
	key textDataKey
	td  *memmap.TextData // nil: nothing to report
}

func cachedTextData(k textDataKey) (td *memmap.TextData, ok bool) {
	c := &textDataCache
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if !ok {
		return nil, false
	}
	c.lru.MoveToFront(e)
	return e.Value.(*textDataEntry).td, true
}

func storeTextData(k textDataKey, td *memmap.TextData) {
	c := &textDataCache
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[textDataKey]*list.Element{}
	}
	if e, ok := c.m[k]; ok {
		c.lru.MoveToFront(e)
		return
	}
	c.m[k] = c.lru.PushFront(&textDataEntry{k, td})
	if c.lru.Len() > textDataCacheSize {
		old := c.lru.Back()
		c.lru.Remove(old)
		delete(c.m, old.Value.(*textDataEntry).key)
	}
}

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
	data, unsure, lazy := elfdata.Analyze(fdReader{ctx, fd}, int64(size))
	td := &memmap.TextData{Ranges: mappableRanges(data), FSUnsure: mappableRanges(unsure), Lazy: lazy}
	if !lazy {
		td.TLSSlots = elfdata.TLSSlots(fdReader{ctx, fd}, int64(size))
	}
	if td.Ranges == nil && td.FSUnsure == nil && td.TLSSlots == nil && !lazy {
		td = nil
	}
	if cacheable {
		storeTextData(key, td)
	}
	return td
}

func mappableRanges(rs []elfdata.Range) []memmap.MappableRange {
	var out []memmap.MappableRange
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
	if pma.private || pma.content == nil || pma.file != memmap.File(mm.mf) {
		return platform.TextSource{}
	}
	id, gen := pma.content.ContentID()
	if id == 0 || gen == nil {
		return platform.TextSource{}
	}
	return platform.TextSource{ID: id, Gen: gen, Off: pma.textOff + uint64(ar.Start-pseg.Start())}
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
			td := pma.textData
			lo := pma.textOff + uint64(ar.Start-pseg.Start())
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
			data, unsure := in(td.Ranges), in(td.FSUnsure)
			if profkeys.On {
				if vseg := mm.vmas.FindSegment(ar.Start); vseg.Ok() && !ar.IsSupersetOf(vseg.Range()) {
					profkeys.Count("mm text pieces: a piece smaller than its mapping", int64(ar.Length()))
				}
			}
			// The slots are in the GOT, outside the text: not clipped to ar.
			var tls []hostarch.Addr
			for _, s := range td.TLSSlots {
				if d := int64(s) - int64(lo); d >= 0 || uint64(-d) <= uint64(ar.Start) {
					tls = append(tls, hostarch.Addr(int64(ar.Start)+d))
				}
			}
			// The pages of a file-owned pma are the file's content (ADR 0066).
			src := mm.textSourceOf(pseg, ar)
			if data != nil || unsure != nil || tls != nil || src.ID != 0 {
				return tm.MapFileText(ar.Start, pma.file, fr, perms, precommit, data, unsure, tls, src)
			}
		}
	}
	// Executable file text with no data ranges (no TextData) is patched by MapFile,
	// the same as MapFileText with none; the latter carries the source (ADR 0066).
	if perms.Execute && pma.content != nil {
		if tm, ok := mm.as.(platform.TextDataMapper); ok {
			if src := mm.textSourceOf(pseg, ar); src.ID != 0 {
				return tm.MapFileText(ar.Start, pma.file, fr, perms, precommit, nil, nil, nil, src)
			}
		}
	}
	return mm.as.MapFile(ar.Start, pma.file, fr, perms, precommit)
}
