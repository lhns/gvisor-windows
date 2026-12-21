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
	"errors"
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// reqMappable is a file whose Translate gives exactly the range required (no
// readahead, so that what a fault gets does not depend on a cache), and records the
// ranges it is asked for. With size set it ends there, as the gofer's file does
// (beyondEOF): a required range past it gets a BusError.
type reqMappable struct {
	memmap.Mappable
	mf   *pgalloc.MemoryFile
	fr   memmap.FileRange // the file's pages: file offset o is at fr.Start+o
	size uint64           // bytes of the file, 0: all of fr
	reqs [][2]memmap.MappableRange
}

func (m *reqMappable) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	m.reqs = append(m.reqs, [2]memmap.MappableRange{required, optional})
	end := required.End
	var err error
	if m.size != 0 && end > m.size {
		end = m.size
		err = &memmap.BusError{Err: errors.New("beyond EOF")}
	}
	if end <= required.Start {
		return nil, err
	}
	src := memmap.MappableRange{Start: required.Start, End: end}
	return []memmap.Translation{{Source: src, File: m.mf, Offset: m.fr.Start + src.Start, Perms: hostarch.ReadExecute}}, err
}

func (m *reqMappable) ContentID() (uint64, func() (uint64, bool)) {
	return 6, func() (uint64, bool) { return 2, true }
}

type pmaInfo struct {
	ar      hostarch.AddrRange
	private bool
}

func pmasOf(mm *MemoryManager) []pmaInfo {
	var out []pmaInfo
	for s := mm.pmas.FirstSegment(); s.Ok(); s = s.NextSegment() {
		out = append(out, pmaInfo{s.Range(), s.ValuePtr().private})
	}
	return out
}

const fetchPages = 16

var fetchVMA = hostarch.AddrRange{Start: 0x100000, End: 0x100000 + fetchPages*hostarch.PageSize}

// fetchFixture is a memory manager with one vma, as the test for each kind of
// mapping builds it.
type fetchFixture struct {
	mm *MemoryManager
	m  *reqMappable // nil for an anonymous vma
	v  vmaIterator
}

type fetchVMAOpts struct {
	anon       bool
	perms      hostarch.AccessType
	private    bool
	textData   bool
	translated bool
	size       uint64 // bytes of the file, 0: all
}

func newFetchFixture(t *testing.T, mf *pgalloc.MemoryFile, fr memmap.FileRange, o fetchVMAOpts) *fetchFixture {
	t.Helper()
	mm := &MemoryManager{}
	mm.as, mm.mf, mm.p = &pieceAS{}, mf, piecePlatform{}
	mm.translated = o.translated
	f := &fetchFixture{mm: mm}
	v := vma{realPerms: o.perms, effectivePerms: o.perms.Effective(), maxPerms: hostarch.AnyAccess, private: o.private}
	if !o.anon {
		f.m = &reqMappable{mf: mf, fr: fr, size: o.size}
		v.mappable = f.m
	}
	if o.textData {
		v.textData = &memmap.TextData{Ranges: []memmap.MappableRange{{Start: 12 * hostarch.PageSize, End: 12*hostarch.PageSize + 16}}}
	}
	mm.activeMu.Lock()
	f.v = mm.vmas.Insert(mm.vmas.FindGap(fetchVMA.Start), fetchVMA, v)
	return f
}

func (f *fetchFixture) done() { f.mm.activeMu.Unlock() }

func pageAR(p int) hostarch.AddrRange {
	return hostarch.AddrRange{Start: fetchVMA.Start + hostarch.Addr(p*hostarch.PageSize), End: fetchVMA.Start + hostarch.Addr((p+1)*hostarch.PageSize)}
}

// TestTextPieceFetchOnlyForCode (ADR 0069): the pmas of the rest of a vma are got
// only for the vma of a text piece, executable and not writable, a private file
// mapping. Every other kind of mapping gets what getPMAsLocked gets, and its
// Mappable is asked for the same ranges.
func TestTextPieceFetchOnlyForCode(t *testing.T) {
	mf, err := pgalloc.NewMemoryFile(nil, pgalloc.MemoryFileOpts{DisableIMAWorkAround: true, DelayedEviction: pgalloc.DelayedEvictionManual})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	fr, err := mf.Allocate(fetchPages*hostarch.PageSize, pgalloc.AllocOpts{Kind: usage.PageCache, Mode: pgalloc.AllocateUncommitted})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	fetch, read, write := hostarch.Execute, hostarch.Read, hostarch.Write
	ctx := context.Background()
	for _, c := range []struct {
		name string
		o    fetchVMAOpts
		at   hostarch.AccessType
	}{
		{"anonymous", fetchVMAOpts{anon: true, perms: hostarch.ReadWrite, private: true}, read},
		{"anonymous, written", fetchVMAOpts{anon: true, perms: hostarch.ReadWrite, private: true}, write},
		{"private, read-only, not executable", fetchVMAOpts{perms: hostarch.Read, private: true, textData: true}, read},
		{"private, read-write, read", fetchVMAOpts{perms: hostarch.ReadWrite, private: true}, read},
		{"private, read-write, written", fetchVMAOpts{perms: hostarch.ReadWrite, private: true}, write},
		{"shared, executable", fetchVMAOpts{perms: hostarch.ReadExecute, textData: true}, fetch},
		{"shared, executable, no text data", fetchVMAOpts{perms: hostarch.ReadExecute}, fetch},
		{"private, writable and executable", fetchVMAOpts{perms: hostarch.AnyAccess, private: true, textData: true}, fetch},
		{"translated, executable", fetchVMAOpts{perms: hostarch.ReadExecute, private: true, textData: true, translated: true}, fetch},
		{"translated, executable, no text data", fetchVMAOpts{perms: hostarch.ReadExecute, private: true, translated: true}, fetch},
	} {
		t.Run(c.name, func(t *testing.T) {
			ar := pageAR(8)
			got := newFetchFixture(t, mf, fr, c.o)
			defer got.done()
			if _, _, err := got.mm.getPMAsForMapLocked(ctx, got.v, ar, c.at, false); err != nil {
				t.Fatalf("getPMAsForMapLocked: %v", err)
			}
			twin := newFetchFixture(t, mf, fr, c.o)
			defer twin.done()
			if _, _, err := twin.mm.getPMAsLocked(ctx, twin.v, ar, c.at, false, false); err != nil {
				t.Fatalf("getPMAsLocked: %v", err)
			}
			if g, w := pmasOf(got.mm), pmasOf(twin.mm); fmt.Sprint(g) != fmt.Sprint(w) {
				t.Errorf("pmas %v, want those of getPMAsLocked, %v", g, w)
			}
			if got.m != nil && fmt.Sprint(got.m.reqs) != fmt.Sprint(twin.m.reqs) {
				t.Errorf("Translate asked for %v, want what getPMAsLocked asks, %v", got.m.reqs, twin.m.reqs)
			}
		})
	}
	// The control: an executable private file mapping gets the pmas of all of it,
	// with text data and without (a content identity only).
	for _, td := range []bool{true, false} {
		t.Run(fmt.Sprintf("control, text data %v", td), func(t *testing.T) {
			f := newFetchFixture(t, mf, fr, fetchVMAOpts{perms: hostarch.ReadExecute, private: true, textData: td})
			defer f.done()
			if _, _, err := f.mm.getPMAsForMapLocked(ctx, f.v, pageAR(8), fetch, false); err != nil {
				t.Fatalf("getPMAsForMapLocked: %v", err)
			}
			at := fetchVMA.Start
			for _, p := range pmasOf(f.mm) {
				if p.ar.Start != at {
					break
				}
				at = p.ar.End
			}
			if at != fetchVMA.End {
				t.Errorf("pmas %v, want all of %v", pmasOf(f.mm), fetchVMA)
			}
		})
	}
}

// TestTextPieceFetchPastEOF (ADR 0069): the vma of a text piece longer than its file
// gets the pmas of the file's part, and the fault in it succeeds; the error of the
// part past the end is not the fault's. A fault past the end gets the error, as
// without pieces.
func TestTextPieceFetchPastEOF(t *testing.T) {
	mf, err := pgalloc.NewMemoryFile(nil, pgalloc.MemoryFileOpts{DisableIMAWorkAround: true, DelayedEviction: pgalloc.DelayedEvictionManual})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	fr, err := mf.Allocate(fetchPages*hostarch.PageSize, pgalloc.AllocOpts{Kind: usage.PageCache, Mode: pgalloc.AllocateUncommitted})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	const filePages = 8
	ctx := context.Background()
	for _, td := range []bool{true, false} {
		t.Run(fmt.Sprintf("text data %v", td), func(t *testing.T) {
			f := newFetchFixture(t, mf, fr, fetchVMAOpts{perms: hostarch.ReadExecute, private: true, textData: td, size: filePages * hostarch.PageSize})
			defer f.done()
			mm := f.mm
			in := pageAR(3)
			if _, _, err := mm.getPMAsForMapLocked(ctx, f.v, in, hostarch.Execute, false); err != nil {
				t.Fatalf("a fault inside the file: %v", err)
			}
			pseg := mm.pmas.FindSegment(in.Start)
			if !pseg.Ok() {
				t.Fatalf("no pma at %v", in)
			}
			if err := mm.mapASLocked(ctx, pseg, in, memmap.PlatformEffectDefault); err != nil {
				t.Fatalf("mapASLocked: %v", err)
			}
			file := hostarch.AddrRange{Start: fetchVMA.Start, End: pageAR(filePages).Start}
			as := mm.as.(*pieceAS)
			if len(as.texts) != 1 || as.texts[0] != file {
				t.Errorf("pieces %v, want the file's part %v as one", as.texts, file)
			}
			if p := mm.pmas.FindSegment(pageAR(filePages).Start); p.Ok() {
				t.Errorf("a pma past the end: %v", p.Range())
			}
			past := pageAR(10)
			_, _, err := mm.getPMAsForMapLocked(ctx, f.v, past, hostarch.Execute, false)
			var be *memmap.BusError
			if !errors.As(err, &be) {
				t.Errorf("a fault past the end: %v, want a BusError", err)
			}
		})
	}
}
