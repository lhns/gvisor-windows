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

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/platform"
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

// recordingAS is an address space that records what mapFileLocked hands to the
// platform.
type recordingAS struct {
	platform.AddressSpace
	texts []platform.TextSource
	plain int
}

func (r *recordingAS) MapFileText(addr hostarch.Addr, f memmap.File, fr memmap.FileRange, at hostarch.AccessType, precommit bool, data, unsure []hostarch.AddrRange, tlsSlots []hostarch.Addr, src platform.TextSource) error {
	r.texts = append(r.texts, src)
	return nil
}

func (r *recordingAS) MapFile(addr hostarch.Addr, f memmap.File, fr memmap.FileRange, at hostarch.AccessType, precommit bool) error {
	r.plain++
	return nil
}

type fakeTextFile struct{ memmap.File }

type fakeContent struct{ id uint64 }

func (c fakeContent) ContentID() (uint64, func() (uint64, bool)) {
	return c.id, func() (uint64, bool) { return 2, true }
}

// TestMapFileTextSource (ADR 0066): the source goes to the platform per pma segment,
// only for file-owned pages. A copy-on-write break keeps the pma's text data and
// content (it only sets private), so the private pages in the middle of a text range
// must carry none, and the file-owned pieces around them each carry their own offset.
func TestMapFileTextSource(t *testing.T) {
	var mm MemoryManager
	as := &recordingAS{}
	mm.as = as
	// (data in the private piece too: without any, mapFileLocked calls MapFile for it, as it
	// always did; the point is that a call that is made carries no source)
	td := &memmap.TextData{Ranges: []memmap.MappableRange{{Start: 0x5000, End: 0x5100}, {Start: 0x9000, End: 0x9100}}}
	file := &fakeTextFile{}
	owned := func(textOff uint64) pma {
		return pma{file: file, off: 0, translatePerms: hostarch.AnyAccess, effectivePerms: hostarch.ReadExecute, maxPerms: hostarch.AnyAccess,
			textData: td, textOff: textOff, content: fakeContent{7}}
	}
	// The range 0x10000-0x1c000 of one vma: file-owned, private (after a write: it
	// stays one pma with the vma's text data and content), file-owned again.
	a, b, c := owned(0x5000), owned(0x9000), owned(0xd000)
	b.private, b.file = true, nil
	// File text without text data (a modern toolchain's binary): MapFile's route, the
	// source goes with MapFileText all the same.
	d := owned(0x11000)
	d.textData = nil
	pmas := []struct {
		ar hostarch.AddrRange
		p  pma
	}{
		{hostarch.AddrRange{Start: 0x10000, End: 0x14000}, a},
		{hostarch.AddrRange{Start: 0x14000, End: 0x18000}, b},
		{hostarch.AddrRange{Start: 0x18000, End: 0x1c000}, c},
		{hostarch.AddrRange{Start: 0x1c000, End: 0x20000}, d},
	}
	gap := mm.pmas.FirstGap()
	for _, x := range pmas {
		seg := mm.pmas.Insert(gap, x.ar, x.p)
		gap = seg.NextGap()
	}
	rx := hostarch.ReadExecute
	for _, x := range pmas {
		pseg := mm.pmas.FindSegment(x.ar.Start)
		if err := mm.mapFileLocked(pseg, x.ar, rx, false); err != nil {
			t.Fatalf("mapFileLocked: %v", err)
		}
	}
	// A part of a pma: the offset is that of its first byte.
	sub := hostarch.AddrRange{Start: 0x11000, End: 0x13000}
	if err := mm.mapFileLocked(mm.pmas.FindSegment(sub.Start), sub, rx, false); err != nil {
		t.Fatalf("mapFileLocked: %v", err)
	}
	want := []platform.TextSource{{ID: 7, Off: 0x5000}, {}, {ID: 7, Off: 0xd000}, {ID: 7, Off: 0x11000}, {ID: 7, Off: 0x6000}}
	if len(as.texts) != len(want) {
		t.Fatalf("%d MapFileText calls (%d MapFile), want %d", len(as.texts), as.plain, len(want))
	}
	for i, w := range want {
		g := as.texts[i]
		if g.ID != w.ID || g.Off != w.Off || (w.ID != 0) != (g.Gen != nil) {
			t.Errorf("call %d: source (id %d, off %#x, gen %v), want (id %d, off %#x)", i, g.ID, g.Off, g.Gen != nil, w.ID, w.Off)
		}
	}
}
