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
	"encoding/binary"
	"fmt"
	"math/rand"
	"testing"
	"time"

	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// TestTextData: the platform leaves data given to MapFileText as it is, in every
// mode, while it patches the code after it (and patches the same bytes mapped
// without data: the text cache tells the two apart). elfdata's own side is
// TestRanges.
func TestTextData(t *testing.T) {
	// A page: data (syscall and %fs patterns, the string table of libjli.so) in
	// [0,0x100), then code: two syscalls and a loop.
	sys := []byte{0xb8, 0x27, 0, 0, 0, 0x0f, 0x05}
	fs := []byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0}
	page := bytes.Repeat([]byte{0x90}, pageSz)
	o := 32
	for i := 0; i < 4; i++ {
		o += copy(page[o:], sys)
		o += copy(page[o:], fs)
	}
	copy(page[o:], "fread\x00strcmp\x00d\x00")
	copy(page[0x100:], []byte{0xb8, 40, 0, 0, 0, 0x0f, 0x05, 0xb8, 0xf4, 1, 0, 0, 0x0f, 0x05, 0xeb, 0xfe})
	data := page[:0x100]

	h := newHarness(t)
	fr := h.pages(page, 1)
	mapData := func(mm *testMM, withData bool) []byte {
		t.Helper()
		var err error
		if withData {
			err = mapText(mm.as.(*addressSpace), textBase, h.mf, fr, rx, false, []hostarch.AddrRange{{Start: textBase, End: textBase + 0x100}}, nil, nil, platform.TextSource{})
		} else {
			err = mm.as.MapFile(textBase, h.mf, fr, rx, false)
		}
		if err != nil {
			t.Fatalf("mapping: %v", err)
		}
		b, ok := mm.as.(*addressSpace).readStub(textBase, 0x100)
		if !ok {
			t.Fatalf("cannot read the text")
		}
		return b
	}
	for i := 0; i < 3; i++ { // patched, patched and kept, from the cache
		mm := h.newMM()
		if b := mapData(mm, true); !bytes.Equal(b, data) {
			t.Fatalf("space %d: the data was patched:\n% x\nwant\n% x", i, b, data)
		}
		cx := h.p.NewContext(pkgcontext.Background())
		ac := newAC(textBase+0x100, 0)
		for _, want := range []uint64{40, 500} {
			if nr := h.syscall(cx, mm, ac); nr != want {
				t.Fatalf("space %d: syscall %d, want %d", i, nr, want)
			}
		}
		cx.Release()
	}
	if b := mapData(h.newMM(), false); bytes.Equal(b, data) {
		t.Fatalf("the same bytes mapped as all code came out unpatched: the syscall patterns should be patched")
	}
}

// TestTextDataSeams: data at the start of each page of a two-page piece mapped
// before the page below it, whose last byte begins an instruction that runs into
// the data (reseam decodes the seam again and repatches it), in three address
// spaces (the second keeps the state, the third takes it from the cache); then the
// lower page of the piece is unmapped and mapped again. The data stays as it is
// throughout and the code runs. Also logs the cost of a 4 MiB piece mapped as
// code and as data, in the same address space history.
func TestTextDataSeams(t *testing.T) {
	blob := func() []byte {
		b := bytes.Repeat([]byte{0x90}, 0x100)
		o := 8
		for i := 0; i < 6; i++ {
			o += copy(b[o:], []byte{0xb8, 0x27, 0, 0, 0, 0x0f, 0x05})
			o += copy(b[o:], []byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0})
		}
		copy(b[o:], "fread\x00strcmp\x00d\x00")
		return b
	}()
	jmp := func(b []byte, at int, from, to uint64) {
		b[at] = 0xe9
		binary.LittleEndian.PutUint32(b[at+1:], uint32(to-(from+uint64(at)+5)))
	}
	lowerBase, upperBase := uint64(textBase), uint64(textBase+pageSz)
	lower := make([]byte, pageSz)
	copy(lower, []byte{0xb8, 40, 0, 0, 0, 0x0f, 0x05})
	jmp(lower, 7, lowerBase, upperBase+0x100)
	lower[pageSz-1] = 0xb8 // mov $imm32,%eax: its operand is the data above
	upper := make([]byte, 2*pageSz)
	copy(upper, blob)
	copy(upper[0x100:], []byte{0xb8, 0xf4, 1, 0, 0, 0x0f, 0x05})
	jmp(upper, 0x107, upperBase, upperBase+pageSz+0x100)
	copy(upper[pageSz:], blob)
	copy(upper[pageSz+0x100:], []byte{0xb8, 60, 0, 0, 0, 0x0f, 0x05, 0xeb, 0xfe})
	data := []hostarch.AddrRange{{Start: hostarch.Addr(upperBase), End: hostarch.Addr(upperBase + 0x100)}, {Start: hostarch.Addr(upperBase + pageSz), End: hostarch.Addr(upperBase + pageSz + 0x100)}}

	h := newHarness(t)
	lfr, ufr := h.pages(lower, 1), h.pages(upper, 2)
	check := func(mm *testMM, what string) {
		t.Helper()
		for _, a := range []uint64{upperBase, upperBase + pageSz} {
			if b, ok := mm.as.(*addressSpace).readStub(a, 0x100); !ok || !bytes.Equal(b, blob) {
				t.Fatalf("%s: the data at %#x was patched:\n% x\nwant\n% x", what, a, b, blob)
			}
		}
		cx := h.p.NewContext(pkgcontext.Background())
		defer cx.Release()
		ac := newAC(lowerBase, 0)
		for _, want := range []uint64{40, 500, 60} {
			if nr := h.syscall(cx, mm, ac); nr != want {
				t.Fatalf("%s: syscall %d, want %d", what, nr, want)
			}
		}
	}
	mapUpper := func(mm *testMM, fr memmap.FileRange, at uint64, d []hostarch.AddrRange) {
		t.Helper()
		if err := mapText(mm.as.(*addressSpace), hostarch.Addr(at), h.mf, fr, rx, false, d, nil, nil, platform.TextSource{}); err != nil {
			t.Fatalf("MapFileText: %v", err)
		}
	}
	hits := h.p.texts.hits.Load()
	var mm *testMM
	for i := 0; i < 3; i++ {
		mm = h.newMM()
		mapUpper(mm, ufr, upperBase, data)
		h.mapAt(mm, lowerBase, lfr, rx)
		check(mm, fmt.Sprintf("space %d", i))
	}
	if n := h.p.texts.hits.Load() - hits; n < 2 {
		t.Errorf("%d patches taken from the cache, want at least 2 (both pieces in the third space)", n)
	}
	mm.as.Unmap(hostarch.Addr(upperBase), pageSz)
	mapUpper(mm, memmap.FileRange{Start: ufr.Start, End: ufr.Start + pageSz}, upperBase, data[:1])
	check(mm, "after the unmap and map of the upper piece's first page")

	// Cost: 4 MiB of bytes without syscall or %fs patterns, as code and as data.
	rnd := make([]byte, 4<<20)
	rand.New(rand.NewSource(1)).Read(rnd)
	for i, c := range rnd {
		if c == 0x0f || c == 0x64 {
			rnd[i] = c - 1
		}
	}
	big := h.pages(rnd, len(rnd)/pageSz)
	for _, asData := range []bool{false, true, false, true} {
		m := h.newMM()
		t0 := time.Now()
		if asData {
			mapUpper(m, big, textBase, []hostarch.AddrRange{{Start: textBase, End: hostarch.Addr(textBase + len(rnd))}})
		} else {
			h.mapAt(m, textBase, big, rx)
		}
		t.Logf("TEXTDATA 4 MiB mapped as data %v: %v", asData, time.Since(t0))
	}
}

// mapText maps the file range fr at addr as a text piece of one part.
func mapText(as *addressSpace, addr hostarch.Addr, f memmap.File, fr memmap.FileRange, at hostarch.AccessType, precommit bool, data, unsure []hostarch.AddrRange, tls []hostarch.Addr, src platform.TextSource) error {
	part := platform.TextPart{AR: hostarch.AddrRange{Start: addr, End: addr + hostarch.Addr(fr.Length())}, File: f, FR: fr}
	return as.MapFileText(addr, []platform.TextPart{part}, at, precommit, data, unsure, tls, platform.TextCode{}, src)
}
