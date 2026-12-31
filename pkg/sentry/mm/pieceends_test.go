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

package mm

import (
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// pieceAS records the ranges of text the platform is handed.
type pieceAS struct {
	platform.AddressSpace
	texts []hostarch.AddrRange
}

func (r *pieceAS) MapFileText(addr hostarch.Addr, parts []platform.TextPart, at hostarch.AccessType, precommit bool, data, unsure []hostarch.AddrRange, tlsSlots []hostarch.Addr, code platform.TextCode, src platform.TextSource) error {
	r.texts = append(r.texts, hostarch.AddrRange{Start: addr, End: parts[len(parts)-1].AR.End})
	return nil
}

func (r *pieceAS) MapFile(addr hostarch.Addr, f memmap.File, fr memmap.FileRange, at hostarch.AccessType, precommit bool) error {
	return fmt.Errorf("MapFile of %#x+%#x: text must go through MapFileText", addr, fr.Length())
}

// piecePlatform maps whole pmas (MapUnit 0), as winstub does.
type piecePlatform struct{ platform.Platform }

func (piecePlatform) MapUnit() uint64 { return 0 }

// cacheMappable is a file whose page cache works as the gofer's on Windows
// (fsimpl/gofer regular_file.go Translate): a fill covers the gaps of the range it
// is asked for, each gap filled by its own allocation; an instruction fetch fills
// the whole optional range, any other access a readahead window from the required
// page; and Translate returns one translation per cached segment that meets the
// required range, as far as the optional range goes.
type cacheMappable struct {
	memmap.Mappable
	mf   *pgalloc.MemoryFile
	segs []cacheSeg // sorted, not overlapping
}

type cacheSeg struct {
	mr  memmap.MappableRange
	off uint64 // memory file offset of mr.Start
}

const pieceReadahead = 4 * hostarch.PageSize // (the gofer's 64 KB, scaled to the test's pages)

func (m *cacheMappable) fill(t testing.TB, fr memmap.MappableRange) {
	at := fr.Start
	var out []cacheSeg
	add := func(gap memmap.MappableRange) {
		if gap.Length() == 0 {
			return
		}
		a, err := m.mf.Allocate(gap.Length(), pgalloc.AllocOpts{Kind: usage.PageCache, Mode: pgalloc.AllocateUncommitted})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		// One page between two allocations, so that no two fills are contiguous in the
		// memory file (the gofer's cache merges only what is).
		if _, err := m.mf.Allocate(hostarch.PageSize, pgalloc.AllocOpts{Kind: usage.PageCache, Mode: pgalloc.AllocateUncommitted}); err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		out = append(out, cacheSeg{gap, a.Start})
	}
	for _, s := range m.segs {
		if s.mr.End <= at || s.mr.Start >= fr.End {
			continue
		}
		if s.mr.Start > at {
			add(memmap.MappableRange{Start: at, End: s.mr.Start})
		}
		at = max(at, s.mr.End)
	}
	if at < fr.End {
		add(memmap.MappableRange{Start: at, End: fr.End})
	}
	m.segs = append(m.segs, out...)
	for i := 1; i < len(m.segs); i++ { // (insertion sort: a handful of segments)
		for j := i; j > 0 && m.segs[j].mr.Start < m.segs[j-1].mr.Start; j-- {
			m.segs[j], m.segs[j-1] = m.segs[j-1], m.segs[j]
		}
	}
}

var pieceTB testing.TB // (the test running cacheMappable.Translate)

func (m *cacheMappable) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	fill := optional
	if !at.Execute {
		fill = memmap.MappableRange{Start: required.Start, End: min(optional.End, max(required.End, required.Start+pieceReadahead))}
	}
	m.fill(pieceTB, fill)
	var ts []memmap.Translation
	for _, s := range m.segs {
		if s.mr.End <= required.Start || s.mr.Start >= required.End {
			continue
		}
		mr := s.mr.Intersect(optional)
		ts = append(ts, memmap.Translation{Source: mr, File: m.mf, Offset: s.off + (mr.Start - s.mr.Start), Perms: hostarch.ReadExecute})
	}
	return ts, nil
}

func (m *cacheMappable) ContentID() (uint64, func() (uint64, bool)) {
	return 5, func() (uint64, bool) { return 2, true }
}

// TestTextPieceIsTheMapping: an executable mapping of a file with text data reaches
// the platform as one piece, its whole range, however the file's page cache was cut
// and whatever touched the mapping first. The piece is what the patched-text cache
// keys on: a piece cut differently at the next engine start misses there and puts
// every later lookup of that process on a new history (ADR 0067, trace in
// windows-profile 50325215416). Each case is one way the cache gets cut.
func TestTextPieceIsTheMapping(t *testing.T) {
	const page = hostarch.PageSize
	const pages = 16
	vmaAR := hostarch.AddrRange{Start: 0x100000, End: 0x100000 + pages*page}
	fetch, read := hostarch.Execute, hostarch.Read
	for _, c := range []struct {
		name    string
		noData  bool                   // file text without text data, with a content identity
		cached  []memmap.MappableRange // segments in the cache before the mapping is used
		touches []struct {
			page int
			at   hostarch.AccessType
		}
	}{
		{name: "fetch first, cold cache (control)", touches: []struct {
			page int
			at   hostarch.AccessType
		}{{0, fetch}}},
		{name: "a read of the code before its first fetch", touches: []struct {
			page int
			at   hostarch.AccessType
		}{{5, read}, {0, fetch}}},
		{name: "a cache cut by earlier reads of the file", cached: []memmap.MappableRange{{Start: 2 * page, End: 6 * page}}, touches: []struct {
			page int
			at   hostarch.AccessType
		}{{0, fetch}}},
		{name: "no text data, a cache cut by earlier reads", noData: true, cached: []memmap.MappableRange{{Start: 2 * page, End: 6 * page}}, touches: []struct {
			page int
			at   hostarch.AccessType
		}{{5, read}, {0, fetch}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			pieceTB = t
			mf, err := pgalloc.NewMemoryFile(nil, pgalloc.MemoryFileOpts{DisableIMAWorkAround: true, DelayedEviction: pgalloc.DelayedEvictionManual})
			if err != nil {
				t.Fatalf("NewMemoryFile: %v", err)
			}
			m := &cacheMappable{mf: mf}
			for _, mr := range c.cached {
				m.fill(t, mr)
			}
			var mm MemoryManager
			as := &pieceAS{}
			mm.as, mm.mf, mm.p = as, mf, piecePlatform{}
			ctx := context.Background()
			td := &memmap.TextData{Ranges: []memmap.MappableRange{{Start: 12 * page, End: 12*page + 16}}}
			if c.noData {
				td = nil
			}
			mm.activeMu.Lock()
			defer mm.activeMu.Unlock()
			vseg := mm.vmas.Insert(mm.vmas.FindGap(vmaAR.Start), vmaAR, vma{
				mappable: m, realPerms: hostarch.ReadExecute, effectivePerms: hostarch.ReadExecute,
				maxPerms: hostarch.AnyAccess, private: true, textData: td,
			})
			fault := func(p int, at hostarch.AccessType) {
				ar := hostarch.AddrRange{Start: vmaAR.Start + hostarch.Addr(p*page), End: vmaAR.Start + hostarch.Addr((p+1)*page)}
				if _, _, err := mm.getPMAsForMapLocked(ctx, vseg, ar, at, false); err != nil {
					t.Fatalf("getPMAs %v: %v", ar, err)
				}
				pseg := mm.pmas.FindSegment(ar.Start) // (the iterator returned may be invalidated)
				if err := mm.mapASLocked(ctx, pseg, ar, memmap.PlatformEffectDefault); err != nil {
					t.Fatalf("mapAS %v: %v", ar, err)
				}
			}
			for _, x := range c.touches {
				fault(x.page, x.at)
			}
			// The program runs the rest of its code: a fetch of each page still unmapped.
			for p := 0; p < pages; p++ {
				a := vmaAR.Start + hostarch.Addr(p*page)
				mapped := false
				for _, r := range as.texts {
					mapped = mapped || r.Contains(a)
				}
				if !mapped {
					fault(p, fetch)
				}
			}
			// The pieces the platform holds at the end: the last call covering each page.
			var pieces []hostarch.AddrRange
			for _, r := range as.texts {
				keep := pieces[:0]
				for _, p := range pieces {
					if !p.Overlaps(r) {
						keep = append(keep, p)
					}
				}
				pieces = append(keep, r)
			}
			if len(pieces) != 1 || pieces[0] != vmaAR {
				t.Errorf("pieces %v (all calls %v), want the mapping %v as one", pieces, as.texts, vmaAR)
			}
		})
	}
}

// Unmap does nothing: a copy-on-write break unmaps what it breaks.
func (r *pieceAS) Unmap(addr hostarch.Addr, length uint64) {}
