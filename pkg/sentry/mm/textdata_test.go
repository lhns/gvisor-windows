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
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// TestExecRoute: the route of each kind of mapping. A translated address space
// (ADR 0049) never takes the lazy route (ADR 0047): the mappings outside the
// translator stay unpatched, anonymous code included, and the translator's own
// text is patched when it is mapped, even when its file is Lazy.
func TestExecRoute(t *testing.T) {
	plain, lazy := &memmap.TextData{}, &memmap.TextData{Lazy: true}
	for _, c := range []struct {
		name                           string
		exec, translated, trText, anon bool
		td                             *memmap.TextData
		want                           execRoute
		shared                         bool
	}{
		{"not executable", false, false, false, true, nil, routeMapFile, false},
		{"not executable, translated", false, true, false, true, nil, routeMapFile, false},
		{"file without text data", true, false, false, false, nil, routeMapFile, false},
		{"file with text data", true, false, false, false, plain, routeText, false},
		{"lazy file", true, false, false, false, lazy, routeLazy, false},
		{"anonymous", true, false, false, true, nil, routeLazy, false},
		{"translated: file", true, true, false, false, nil, routeUnpatched, false},
		{"translated: file with text data", true, true, false, false, plain, routeUnpatched, false},
		{"translated: lazy file", true, true, false, false, lazy, routeUnpatched, false},
		{"translated: anonymous", true, true, false, true, nil, routeUnpatched, false},
		{"translator text", true, true, true, false, nil, routeMapFile, false},
		{"translator text with text data", true, true, true, false, plain, routeText, false},
		{"translator text, lazy file", true, true, true, false, lazy, routeText, false},
		// ADR 0059: a shared mapping runs as the shared memory, whatever its file.
		{"shared", true, false, false, false, nil, routeUnpatched, true},
		{"shared file with text data", true, false, false, false, plain, routeUnpatched, true},
		{"shared lazy file", true, false, false, false, lazy, routeUnpatched, true},
		{"shared, not executable", false, false, false, false, nil, routeMapFile, true},
	} {
		if got := execRouteOf(c.exec, c.translated, c.trText, c.anon, c.shared, c.td); got != c.want {
			t.Errorf("%s: execRouteOf = %d, want %d", c.name, got, c.want)
		}
	}
}

// textCall is one MapFileText call.
type textCall struct {
	addr      hostarch.Addr
	parts     []platform.TextPart
	precommit bool
	data      []hostarch.AddrRange
	src       platform.TextSource
}

// end is where the piece ends.
func (c textCall) end() hostarch.Addr { return c.parts[len(c.parts)-1].AR.End }

// recordingAS is an address space that records what the memory manager hands to the
// platform.
type recordingAS struct {
	platform.AddressSpace
	texts  []platform.TextSource
	calls  []textCall
	unmaps []hostarch.AddrRange
	plain  int
}

func (r *recordingAS) MapFileText(addr hostarch.Addr, parts []platform.TextPart, at hostarch.AccessType, precommit bool, data, unsure []hostarch.AddrRange, tlsSlots []hostarch.Addr, code platform.TextCode, src platform.TextSource) error {
	r.texts = append(r.texts, src)
	r.calls = append(r.calls, textCall{addr, parts, precommit, data, src})
	return nil
}

func (r *recordingAS) MapFile(addr hostarch.Addr, f memmap.File, fr memmap.FileRange, at hostarch.AccessType, precommit bool) error {
	r.plain++
	return nil
}

func (r *recordingAS) Unmap(addr hostarch.Addr, length uint64) {
	r.unmaps = append(r.unmaps, hostarch.AddrRange{Start: addr, End: addr + hostarch.Addr(length)})
}

type fakeContent struct{ id uint64 }

func (c fakeContent) ContentID() (uint64, func() (uint64, bool)) {
	return c.id, func() (uint64, bool) { return 2, true }
}

// textPiecesMM is a memory manager whose pmas are those of a few text mappings of one
// file (ADR 0069), made by hand: each run of adjacent pmas is one mapping.
//
//   - 0x10000-0x14000: one file-owned pma.
//   - 0x20000-0x2c000: file-owned, private (after a copy-on-write break: the pma keeps
//     the vma's text data and content, it only sets private), file-owned again.
//   - 0x30000-0x38000: two file-owned pmas, cut as two page cache segments.
//   - 0x40000-0x44000: file text without text data (a modern toolchain's binary).
func textPiecesMM() (*MemoryManager, *recordingAS) {
	var mm MemoryManager
	as := &recordingAS{}
	mm.as, mm.p = as, piecePlatform{}
	mm.layout = arch.MmapLayout{MinAddr: 0x1000, MaxAddr: 0x7fff00000000}
	// (data in the private piece too)
	td := &memmap.TextData{Ranges: []memmap.MappableRange{{Start: 0x5000, End: 0x5100}, {Start: 0x9000, End: 0x9100}}}
	mm.mf = &pgalloc.MemoryFile{} // (only compared)
	file := memmap.File(mm.mf)
	owned := func(textOff uint64) pma {
		return pma{file: file, off: 0, translatePerms: hostarch.AnyAccess, effectivePerms: hostarch.ReadExecute, maxPerms: hostarch.AnyAccess,
			textData: td, textOff: textOff, content: fakeContent{7}, needCOW: true}
	}
	b := owned(0x9000)
	b.private, b.needCOW = true, false
	d := owned(0x21000)
	d.textData = nil
	pmas := []struct {
		ar hostarch.AddrRange
		p  pma
	}{
		{hostarch.AddrRange{Start: 0x10000, End: 0x14000}, owned(0x5000)},
		{hostarch.AddrRange{Start: 0x20000, End: 0x24000}, owned(0x5000)},
		{hostarch.AddrRange{Start: 0x24000, End: 0x28000}, b},
		{hostarch.AddrRange{Start: 0x28000, End: 0x2c000}, owned(0xd000)},
		{hostarch.AddrRange{Start: 0x30000, End: 0x34000}, owned(0x11000)},
		{hostarch.AddrRange{Start: 0x34000, End: 0x38000}, owned(0x15000)},
		{hostarch.AddrRange{Start: 0x40000, End: 0x44000}, d},
	}
	gap := mm.pmas.FirstGap()
	for _, x := range pmas {
		seg := mm.pmas.Insert(gap, x.ar, x.p)
		gap = seg.NextGap()
	}
	return &mm, as
}

// TestMapFileTextSource (ADR 0066, 0069): a text mapping reaches the platform as one
// piece, its pmas its parts, whatever part of it was faulted. The source is the
// file's only if every part is file-owned, and its offset that of the piece's first
// byte; a private part gives the piece none.
func TestMapFileTextSource(t *testing.T) {
	mm, as := textPiecesMM()
	ctx := context.Background()
	fault := func(ar hostarch.AddrRange, effect memmap.MMapPlatformEffect) {
		t.Helper()
		if err := mm.mapASLocked(ctx, mm.pmas.FindSegment(ar.Start), ar, effect); err != nil {
			t.Fatalf("mapASLocked %v: %v", ar, err)
		}
	}
	for _, ar := range []hostarch.AddrRange{
		{Start: 0x10000, End: 0x14000}, {Start: 0x20000, End: 0x24000}, {Start: 0x24000, End: 0x28000},
		{Start: 0x30000, End: 0x34000}, {Start: 0x40000, End: 0x44000},
		{Start: 0x11000, End: 0x13000}, // a part of a pma: the piece is the same
	} {
		fault(ar, memmap.PlatformEffectDefault)
	}
	type want struct {
		piece hostarch.AddrRange
		parts int
		src   platform.TextSource
	}
	for i, w := range []want{
		{hostarch.AddrRange{Start: 0x10000, End: 0x14000}, 1, platform.TextSource{ID: 7, Off: 0x5000}},
		{hostarch.AddrRange{Start: 0x20000, End: 0x2c000}, 3, platform.TextSource{}}, // (a private part)
		{hostarch.AddrRange{Start: 0x20000, End: 0x2c000}, 3, platform.TextSource{}},
		{hostarch.AddrRange{Start: 0x30000, End: 0x38000}, 2, platform.TextSource{ID: 7, Off: 0x11000}},
		{hostarch.AddrRange{Start: 0x40000, End: 0x44000}, 1, platform.TextSource{ID: 7, Off: 0x21000}}, // (no text data: MapFile's route, the source goes all the same)
		{hostarch.AddrRange{Start: 0x10000, End: 0x14000}, 1, platform.TextSource{ID: 7, Off: 0x5000}},
	} {
		if i >= len(as.calls) {
			t.Fatalf("%d MapFileText calls (%d MapFile), want more", len(as.calls), as.plain)
		}
		c := as.calls[i]
		got := hostarch.AddrRange{Start: c.addr, End: c.end()}
		if got != w.piece || len(c.parts) != w.parts {
			t.Errorf("call %d: piece %v of %d parts, want %v of %d", i, got, len(c.parts), w.piece, w.parts)
		}
		at := c.addr
		for _, p := range c.parts {
			if p.AR.Start != at {
				t.Errorf("call %d: part %v does not start where the one before ends, %#x", i, p.AR, at)
			}
			at = p.AR.End
		}
		g := c.src
		if g.ID != w.src.ID || g.Off != w.src.Off || (w.src.ID != 0) != (g.Gen != nil) {
			t.Errorf("call %d: source (id %d, off %#x, gen %v), want (id %d, off %#x)", i, g.ID, g.Off, g.Gen != nil, w.src.ID, w.src.Off)
		}
	}
	if len(as.calls) != 6 || as.plain != 0 {
		t.Errorf("%d MapFileText calls and %d MapFile, want 6 and 0", len(as.calls), as.plain)
	}
	// The data ranges of the whole piece, each clipped to it.
	if d := as.calls[1].data; len(d) != 2 || d[0] != (hostarch.AddrRange{Start: 0x20000, End: 0x20100}) || d[1] != (hostarch.AddrRange{Start: 0x24000, End: 0x24100}) {
		t.Errorf("data of the piece with a private part: %v", d)
	}
}

// TestTextPieceEffects (ADR 0069): populate and commit map the piece whole, though
// they map only the range asked for otherwise; commit says so to the platform.
func TestTextPieceEffects(t *testing.T) {
	mm, as := textPiecesMM()
	mid := hostarch.AddrRange{Start: 0x26000, End: 0x27000}
	for i, e := range []memmap.MMapPlatformEffect{memmap.PlatformEffectPopulate, memmap.PlatformEffectCommit} {
		if err := mm.mapASLocked(context.Background(), mm.pmas.FindSegment(mid.Start), mid, e); err != nil {
			t.Fatalf("mapASLocked: %v", err)
		}
		if len(as.calls) != i+1 {
			t.Fatalf("effect %v: %d MapFileText calls, want %d", e, len(as.calls), i+1)
		}
		c := as.calls[i]
		if got := (hostarch.AddrRange{Start: c.addr, End: c.end()}); got != (hostarch.AddrRange{Start: 0x20000, End: 0x2c000}) {
			t.Errorf("effect %v: piece %v, want 0x20000-0x2c000", e, got)
		}
		if c.precommit != (e == memmap.PlatformEffectCommit) {
			t.Errorf("effect %v: precommit %v", e, c.precommit)
		}
	}
}

// TestTextPieceUnmap (ADR 0069): unmapping any part of a mapped piece unmaps it
// whole, so the next fault maps it whole again; other ranges are unmapped as asked.
func TestTextPieceUnmap(t *testing.T) {
	mm, as := textPiecesMM()
	ctx := context.Background()
	for _, ar := range []hostarch.AddrRange{{Start: 0x20000, End: 0x24000}, {Start: 0x30000, End: 0x34000}} {
		if err := mm.mapASLocked(ctx, mm.pmas.FindSegment(ar.Start), ar, memmap.PlatformEffectDefault); err != nil {
			t.Fatalf("mapASLocked: %v", err)
		}
	}
	piece := hostarch.AddrRange{Start: 0x20000, End: 0x2c000}
	// The invalidation of one page of the piece (eviction, truncate, a COW break).
	mm.unmapASLocked(hostarch.AddrRange{Start: 0x25000, End: 0x26000})
	// A range that overlaps no piece, and the piece again (it is not mapped now).
	mm.unmapASLocked(hostarch.AddrRange{Start: 0x50000, End: 0x51000})
	mm.unmapASLocked(hostarch.AddrRange{Start: 0x27000, End: 0x28000})
	// A range that ends in the middle of the other piece, and starts before it.
	mm.unmapASLocked(hostarch.AddrRange{Start: 0x2d000, End: 0x31000})
	want := []hostarch.AddrRange{piece, {Start: 0x50000, End: 0x51000}, {Start: 0x27000, End: 0x28000}, {Start: 0x2d000, End: 0x38000}}
	if len(as.unmaps) != len(want) {
		t.Fatalf("unmaps %v, want %v", as.unmaps, want)
	}
	for i, w := range want {
		if as.unmaps[i] != w {
			t.Errorf("unmap %d: %v, want %v", i, as.unmaps[i], w)
		}
	}
	// The next fault maps the piece whole again.
	n := len(as.calls)
	if err := mm.mapASLocked(ctx, mm.pmas.FindSegment(0x25000), hostarch.AddrRange{Start: 0x25000, End: 0x26000}, memmap.PlatformEffectDefault); err != nil {
		t.Fatalf("mapASLocked: %v", err)
	}
	if len(as.calls) != n+1 || as.calls[n].addr != piece.Start || as.calls[n].end() != piece.End {
		t.Errorf("after the unmap: calls %d, want a call for %v", len(as.calls)-n, piece)
	}
}

// fileMappable is a Mappable of a file whose pages are the memory file's, with an identity.
type fileMappable struct {
	memmap.Mappable
	mf *pgalloc.MemoryFile
	fr memmap.FileRange // the file's pages: file offset o is at fr.Start+o
	id uint64
}

func (m *fileMappable) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	return []memmap.Translation{{Source: optional, File: m.mf, Offset: m.fr.Start + optional.Start, Perms: hostarch.ReadExecute}}, nil
}

func (m *fileMappable) ContentID() (uint64, func() (uint64, bool)) {
	return m.id, func() (uint64, bool) { return 2, true }
}

// TestMapFileTextSourceOffsets: through the pmas the memory manager makes by
// translating (not built by hand), executable file ranges at different file offsets
// reach the platform with their own Mappable offsets, with or without text data; a
// data mapping of the file carries no content (so it merges as before).
func TestMapFileTextSourceOffsets(t *testing.T) {
	const page = hostarch.PageSize
	mf, err := pgalloc.NewMemoryFile(nil, pgalloc.MemoryFileOpts{DisableIMAWorkAround: true})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	fr, err := mf.Allocate(16*page, pgalloc.AllocOpts{Kind: usage.PageCache, Mode: pgalloc.AllocateUncommitted})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	var mm MemoryManager
	as := &recordingAS{}
	mm.as, mm.mf = as, mf
	m := &fileMappable{mf: mf, fr: fr, id: 9}
	ctx := context.Background()
	type mapping struct {
		ar    hostarch.AddrRange
		off   uint64
		perms hostarch.AccessType
		td    *memmap.TextData
	}
	maps := []mapping{
		{hostarch.AddrRange{Start: 0x10000, End: 0x10000 + 2*page}, 2 * page, hostarch.ReadExecute, nil},
		{hostarch.AddrRange{Start: 0x20000, End: 0x20000 + 2*page}, 5 * page, hostarch.ReadExecute, nil},
		{hostarch.AddrRange{Start: 0x30000, End: 0x30000 + 2*page}, 8 * page, hostarch.ReadExecute, &memmap.TextData{Ranges: []memmap.MappableRange{{Start: 8 * page, End: 8*page + 16}}}},
		{hostarch.AddrRange{Start: 0x40000, End: 0x40000 + 2*page}, 11 * page, hostarch.ReadWrite, nil},
	}
	mm.activeMu.Lock()
	defer mm.activeMu.Unlock()
	for _, x := range maps {
		vseg := mm.vmas.Insert(mm.vmas.FindGap(x.ar.Start), x.ar, vma{
			mappable: m, off: x.off, realPerms: x.perms, effectivePerms: x.perms.Effective(),
			maxPerms: hostarch.AnyAccess, private: true, textData: x.td,
		})
		if _, _, err := mm.getPMAsInternalLocked(ctx, vseg, x.ar, hostarch.Read, false, false); err != nil {
			t.Fatalf("getPMAs %v: %v", x.ar, err)
		}
		pseg := mm.pmas.FindSegment(x.ar.Start)
		if !pseg.Ok() {
			t.Fatalf("no pma at %v", x.ar)
		}
		if got := pseg.ValuePtr().textOff; got != x.off {
			t.Errorf("%v: pma textOff %#x, want %#x", x.ar, got, x.off)
		}
		if (pseg.ValuePtr().content != nil) != x.perms.Execute {
			t.Errorf("%v: pma content set %v, want %v", x.ar, pseg.ValuePtr().content != nil, x.perms.Execute)
		}
		if err := mm.mapFileLocked(pseg, x.ar, x.perms, false); err != nil {
			t.Fatalf("mapFileLocked: %v", err)
		}
	}
	if len(as.texts) != 3 || as.plain != 1 {
		t.Fatalf("%d MapFileText calls and %d MapFile, want 3 and 1", len(as.texts), as.plain)
	}
	for i, off := range []uint64{2 * page, 5 * page, 8 * page} {
		if g := as.texts[i]; g.ID != 9 || g.Off != off {
			t.Errorf("call %d: source (id %d, off %#x), want (9, %#x)", i, g.ID, g.Off, off)
		}
	}
}
