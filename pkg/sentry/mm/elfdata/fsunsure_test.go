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

package elfdata

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"testing"
)

func rel32(d int) uint32 { return uint32(int32(d)) }

// ehELF builds an x86-64 ELF file with one R E segment over [0,0x1000) at
// 0x400000: .text at 0x200 (0x100 bytes), a function in its first 0xC0 bytes
// described by one FDE of .eh_frame (at 0x400, CIE "zR" with pcrel sdata4) and the
// binary search table of .eh_frame_hdr (at 0x500, with PT_GNU_EH_FRAME); the rest
// of .text is a table. The section headers are at 0x1000. mod changes the bytes.
func ehELF(mod func(b []byte)) []byte {
	le := binary.LittleEndian
	b := make([]byte, 0x1200)
	copy(b, "\x7fELF\x02\x01\x01")
	le.PutUint16(b[16:], 3)
	le.PutUint16(b[18:], 62)
	le.PutUint64(b[24:], 0x400200)
	le.PutUint64(b[32:], 64)
	le.PutUint64(b[40:], 0x1000)
	le.PutUint16(b[54:], 56)
	le.PutUint16(b[56:], 2)
	le.PutUint16(b[58:], 64)
	le.PutUint16(b[60:], 5)
	le.PutUint16(b[62:], 4)
	ph := func(i int, typ, flags uint32, off, va, sz uint64) {
		p := b[64+56*i:]
		le.PutUint32(p, typ)
		le.PutUint32(p[4:], flags)
		le.PutUint64(p[8:], off)
		le.PutUint64(p[16:], va)
		le.PutUint64(p[32:], sz)
		le.PutUint64(p[40:], sz)
	}
	ph(0, 1, 5, 0, 0x400000, 0x1000)
	ph(1, 0x6474e550, 4, 0x500, 0x400500, 20)
	// .eh_frame: CIE (length 16, id 0, version 1, "zR", code align 1, data align
	// -8, return register 16, augmentation data: 0x1b), then the FDE.
	copy(b[0x400:], []byte{16, 0, 0, 0, 0, 0, 0, 0, 1, 'z', 'R', 0, 1, 0x78, 16, 1, 0x1b, 0, 0, 0})
	copy(b[0x414:], []byte{16, 0, 0, 0, 0x18, 0, 0, 0})
	le.PutUint32(b[0x41c:], rel32(0x200-0x41c)) // pc_begin, relative to itself
	le.PutUint32(b[0x420:], 0xC0)               // pc_range
	// .eh_frame_hdr: version 1, pcrel sdata4 .eh_frame pointer, udata4 count,
	// datarel sdata4 table.
	copy(b[0x500:], []byte{1, 0x1b, 3, 0x3b})
	le.PutUint32(b[0x504:], rel32(0x400-0x504))
	le.PutUint32(b[0x508:], 1)
	le.PutUint32(b[0x50c:], rel32(0x200-0x500))
	le.PutUint32(b[0x510:], rel32(0x414-0x500))
	for i := 0x2c0; i < 0x300; i++ {
		b[i] = 0x48 // not padding: elfdata drops gaps of nothing but padding
	}
	names := "\x00.text\x00.eh_frame\x00.eh_frame_hdr\x00.shstrtab\x00"
	copy(b[0x600:], names)
	sh := func(i int, name, typ uint32, flags, off, sz uint64) {
		s := b[0x1000+64*i:]
		le.PutUint32(s, name)
		le.PutUint32(s[4:], typ)
		le.PutUint64(s[8:], flags)
		le.PutUint64(s[16:], 0x400000+off)
		le.PutUint64(s[24:], off)
		le.PutUint64(s[32:], sz)
	}
	sh(1, 1, 1, 6, 0x200, 0x100)
	sh(2, 7, 1, 2, 0x400, 0x2c)
	sh(3, 17, 1, 2, 0x500, 20)
	s := b[0x1000+64*4:]
	le.PutUint32(s, 31)
	le.PutUint32(s[4:], 3)
	le.PutUint64(s[24:], 0x600)
	le.PutUint64(s[32:], uint64(len(names)))
	if mod != nil {
		mod(b)
	}
	return b
}

// TestFSUnsure: elfdata finds the code that no FDE covers (a table in .text), and
// refuses, finding nothing, whatever it does not understand.
func TestFSUnsure(t *testing.T) {
	unsure := func(b []byte) []Range { return fsUnsureOf(bytes.NewReader(b), int64(len(b))) }
	le := binary.LittleEndian
	if got, want := unsure(ehELF(nil)), []Range{{Start: 0x2c0, End: 0x300}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("function and table: %v, want %v", got, want)
	}
	for _, tc := range []struct {
		name string
		mod  func(b []byte)
	}{
		{"no PT_GNU_EH_FRAME", func(b []byte) { le.PutUint32(b[64+56:], 0) }},
		{"table encoding pcrel", func(b []byte) { b[0x503] = 0x1b }},
		{"count encoding", func(b []byte) { b[0x502] = 0x04 }},
		{"version", func(b []byte) { b[0x500] = 2 }},
		{"no FDE", func(b []byte) { le.PutUint32(b[0x508:], 0) }},
		{"FDE pc_begin differs from the table", func(b []byte) { le.PutUint32(b[0x50c:], rel32(0x210-0x500)) }},
		{"less than half covered", func(b []byte) { le.PutUint32(b[0x420:], 0x40) }},
		{"64-bit FDE", func(b []byte) { le.PutUint32(b[0x414:], 0xffffffff) }},
		{"CIE pointer outside", func(b []byte) { le.PutUint32(b[0x418:], 0x7000) }},
		{"CIE augmentation without z", func(b []byte) { b[0x409] = 'y' }},
		{"FDE encoding absptr udata2", func(b []byte) { b[0x410] = 0x02 }},
		{"FDE encoding aligned", func(b []byte) { b[0x410] = 0x50 }},
		{"Go binary", func(b []byte) { copy(b[0x600+1:], ".gopclntab\x00") }},
		{"truncated", nil},
	} {
		b := ehELF(tc.mod)
		if tc.name == "truncated" {
			b = b[:0x510]
		}
		if got := unsure(b); got != nil {
			t.Errorf("%s: %v, want nil", tc.name, got)
		}
	}
}

// TestLazyELF: a file is lazy (its pages are patched when they first run) exactly
// when it has neither usable section headers nor PT_GNU_EH_FRAME; the decision is
// counted, and a lazy file has no data or unsure ranges.
func TestLazyELF(t *testing.T) {
	le := binary.LittleEndian
	noSections := func(b []byte) { le.PutUint64(b[40:], 0); le.PutUint16(b[60:], 0) }
	noEHFrame := func(b []byte) { le.PutUint32(b[64+56:], 0) } // PT_GNU_EH_FRAME becomes PT_NULL
	for _, tc := range []struct {
		name string
		mod  func(b []byte)
		lazy bool
	}{
		{"sections and eh_frame_hdr", nil, false},
		{"no sections, eh_frame_hdr", noSections, false},
		{"sections, no eh_frame_hdr", noEHFrame, false},
		{"neither", func(b []byte) { noSections(b); noEHFrame(b) }, true},
		{"unreadable sections, no eh_frame_hdr", func(b []byte) { le.PutUint64(b[40:], 1<<40); noEHFrame(b) }, true},
		{"too many sections, no eh_frame_hdr", func(b []byte) { le.PutUint16(b[60:], 9000); noEHFrame(b) }, true},
		{"not an ELF file", func(b []byte) { b[0] = 0; noSections(b); noEHFrame(b) }, true},
		{"not an ELF file, sections and eh_frame_hdr", func(b []byte) { b[0] = 0 }, true},
	} {
		b := ehELF(tc.mod)
		before := RefusalCount(lazyWhy) + RefusalCount(lazyNotELF)
		data, unsure, lazy := Analyze(bytes.NewReader(b), int64(len(b)))
		if lazy != tc.lazy {
			t.Errorf("%s: lazy = %v, want %v", tc.name, lazy, tc.lazy)
		}
		if n := RefusalCount(lazyWhy) + RefusalCount(lazyNotELF) - before; (n == 1) != tc.lazy || n > 1 {
			t.Errorf("%s: counted %d times", tc.name, n)
		}
		if lazy && (data != nil || unsure != nil) {
			t.Errorf("%s: lazy with ranges %v %v", tc.name, data, unsure)
		}
	}
}

// ---- FSUnsure on built files ---------------------------------------------

// ehCIE describes a CIE of a test file: version, augmentation string, and the
// encoding of the FDE pointers (the 'R' augmentation).
type ehCIE struct {
	ver byte
	aug string
	enc byte
}

// ehFDE is an FDE: its CIE (index) and the code it covers (file offset, length).
type ehFDE struct {
	cie       int
	off, size uint64
}

type ehSpec struct {
	cies     []ehCIE
	fdes     []ehFDE // in the order of the file; the table is sorted
	textSize int     // of .text at 0x1000 (0: 0x1000)
	two      bool    // the code is in two PT_LOAD segments, the second at another address
	fill     byte    // the byte of .text (0: 0x48)
	patch    func(text []byte)
}

// ehLay is where the parts of a built file are.
type ehLay struct {
	ehOff, hdrOff, tableOff, namesOff, shOff int
}

const (
	ehTextOff  = 0x1000
	ehBase     = 0x400000
	ehFrameLen = 0x800
)

// buildEH builds an x86-64 ELF file with .text at 0x1000, .eh_frame after it and
// .eh_frame_hdr after that (with PT_GNU_EH_FRAME), described by sp; mod changes the
// bytes.
func buildEH(sp ehSpec, mod func(b []byte, lay ehLay)) []byte {
	b, _ := buildEHL(sp, mod)
	return b
}

func buildEHL(sp ehSpec, mod func(b []byte, lay ehLay)) ([]byte, ehLay) {
	le := binary.LittleEndian
	T := sp.textSize
	if T == 0 {
		T = 0x1000
	}
	split := ehTextOff + T/2
	vaB := ehBase + split + 0x10000
	va := func(off int) int64 {
		if sp.two && off >= split {
			return int64(vaB + off - split)
		}
		return int64(ehBase + off)
	}
	lay := ehLay{ehOff: ehTextOff + T}
	lay.hdrOff = lay.ehOff + ehFrameLen
	lay.tableOff = lay.hdrOff + 12
	hdrEnd := lay.tableOff + 8*len(sp.fdes)
	names := "\x00.text\x00.eh_frame\x00.eh_frame_hdr\x00.shstrtab\x00"
	namesOff := hdrEnd
	lay.namesOff = namesOff
	lay.shOff = (namesOff + len(names) + 15) &^ 15
	b := make([]byte, lay.shOff+5*64)
	fill := sp.fill
	if fill == 0 {
		fill = 0x48
	}
	for i := ehTextOff; i < ehTextOff+T; i++ {
		b[i] = fill
	}
	if sp.patch != nil {
		sp.patch(b[ehTextOff : ehTextOff+T])
	}
	copy(b, "\x7fELF\x02\x01\x01")
	le.PutUint16(b[16:], 3)
	le.PutUint16(b[18:], 62)
	le.PutUint64(b[24:], uint64(va(ehTextOff)))
	le.PutUint64(b[32:], 64)
	le.PutUint64(b[40:], uint64(lay.shOff))
	le.PutUint16(b[54:], 56)
	nph := 2
	if sp.two {
		nph = 3
	}
	le.PutUint16(b[56:], uint16(nph))
	le.PutUint16(b[58:], 64)
	le.PutUint16(b[60:], 5)
	le.PutUint16(b[62:], 4)
	ph := func(i int, typ, flags uint32, off, vaddr, sz uint64) {
		p := b[64+56*i:]
		le.PutUint32(p, typ)
		le.PutUint32(p[4:], flags)
		le.PutUint64(p[8:], off)
		le.PutUint64(p[16:], vaddr)
		le.PutUint64(p[32:], sz)
		le.PutUint64(p[40:], sz)
	}
	if sp.two {
		ph(0, 1, 5, 0, ehBase, uint64(split))
		ph(1, 1, 5, uint64(split), uint64(vaB), uint64(hdrEnd-split))
		ph(2, 0x6474e550, 4, uint64(lay.hdrOff), uint64(va(lay.hdrOff)), uint64(hdrEnd-lay.hdrOff))
	} else {
		ph(0, 1, 5, 0, ehBase, uint64(hdrEnd))
		ph(1, 0x6474e550, 4, uint64(lay.hdrOff), uint64(va(lay.hdrOff)), uint64(hdrEnd-lay.hdrOff))
	}

	// .eh_frame: the CIEs, then the FDEs.
	put := func(dst []byte, enc byte, v int64) []byte {
		switch enc & 0x0f {
		case 0x03, 0x0b:
			return le.AppendUint32(dst, uint32(v))
		default: // absptr, udata8, sdata8
			return le.AppendUint64(dst, uint64(v))
		}
	}
	var eh []byte
	cieOff := make([]int, len(sp.cies))
	for i, c := range sp.cies {
		cieOff[i] = len(eh)
		body := []byte{c.ver}
		body = append(body, c.aug...)
		body = append(body, 0, 1, 0x78) // code alignment 1, data alignment -8
		body = append(body, 16)         // return register (uleb in version 3: the same byte)
		var ad []byte
		for _, ch := range c.aug[1:] {
			switch ch {
			case 'R':
				ad = append(ad, c.enc)
			case 'P':
				ad = append(ad, 0x1b, 0, 0, 0, 0)
			case 'L':
				ad = append(ad, 0x1b)
			}
		}
		body = append(body, byte(len(ad)))
		body = append(body, ad...)
		n := 4 + len(body)
		for n < 16 || n%4 != 0 {
			body = append(body, 0) // DW_CFA_nop
			n++
		}
		eh = le.AppendUint32(eh, uint32(n))
		eh = le.AppendUint32(eh, 0)
		eh = append(eh, body...)
	}
	fdeOff := make([]int, len(sp.fdes))
	for i, f := range sp.fdes {
		fdeOff[i] = len(eh)
		c := sp.cies[f.cie]
		start := len(eh)
		eh = le.AppendUint32(eh, 0) // length, below
		eh = le.AppendUint32(eh, uint32(start+4-cieOff[f.cie]))
		v := va(int(f.off))
		if c.enc&0x70 == 0x10 {
			v -= int64(va(lay.ehOff) + int64(len(eh)))
		}
		eh = put(eh, c.enc, v)
		eh = put(eh, c.enc, int64(f.size))
		eh = append(eh, 0) // augmentation data length
		for (len(eh)-start)%4 != 0 {
			eh = append(eh, 0)
		}
		le.PutUint32(eh[start:], uint32(len(eh)-start-4))
	}
	copy(b[lay.ehOff:lay.ehOff+ehFrameLen], eh)

	// .eh_frame_hdr: version 1, pcrel sdata4 .eh_frame pointer, udata4 count,
	// datarel sdata4 table sorted by start.
	copy(b[lay.hdrOff:], []byte{1, 0x1b, 3, 0x3b})
	le.PutUint32(b[lay.hdrOff+4:], uint32(int32(va(lay.ehOff)-(va(lay.hdrOff)+4))))
	le.PutUint32(b[lay.hdrOff+8:], uint32(len(sp.fdes)))
	order := make([]int, len(sp.fdes))
	for i := range order {
		order[i] = i
	}
	for i := range order { // (insertion sort by start)
		for j := i; j > 0 && sp.fdes[order[j]].off < sp.fdes[order[j-1]].off; j-- {
			order[j], order[j-1] = order[j-1], order[j]
		}
	}
	for k, i := range order {
		o := lay.tableOff + 8*k
		le.PutUint32(b[o:], uint32(int32(va(int(sp.fdes[i].off))-va(lay.hdrOff))))
		le.PutUint32(b[o+4:], uint32(int32(va(lay.ehOff+fdeOff[i])-va(lay.hdrOff))))
	}

	copy(b[namesOff:], names)
	sh := func(i int, name, typ uint32, flags uint64, off int, sz int) {
		s := b[lay.shOff+64*i:]
		le.PutUint32(s, name)
		le.PutUint32(s[4:], typ)
		le.PutUint64(s[8:], flags)
		if flags&2 != 0 {
			le.PutUint64(s[16:], uint64(va(off)))
		}
		le.PutUint64(s[24:], uint64(off))
		le.PutUint64(s[32:], uint64(sz))
	}
	sh(1, 1, 1, 6, ehTextOff, T)
	sh(2, 7, 1, 2, lay.ehOff, len(eh))
	sh(3, 17, 1, 2, lay.hdrOff, hdrEnd-lay.hdrOff)
	sh(4, 31, 3, 0, namesOff, len(names))
	if mod != nil {
		mod(b, lay)
	}
	return b, lay
}

// TestFSUnsureELF: FSUnsure on files with several CIEs and FDEs, the FDE pointer
// formats, version 3, the P, L, S and B augmentations, two PT_LOADs, gaps of
// padding and short gaps (dropped), and the refusals, which are counted.
func TestFSUnsureELF(t *testing.T) {
	unsure := func(b []byte) []Range { return fsUnsureOf(bytes.NewReader(b), int64(len(b))) }
	r := func(lo, hi uint64) Range { return Range{Start: lo, End: hi} }
	zR := []ehCIE{{1, "zR", 0x1b}}
	basic := []ehFDE{{0, 0x1000, 0xc00}}
	check := func(name string, sp ehSpec, mod func(b []byte, lay ehLay), want []Range) {
		t.Helper()
		if got := unsure(buildEH(sp, mod)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
	check("one function", ehSpec{cies: zR, fdes: basic}, nil, []Range{r(0x1c00, 0x2000)})
	check("version 3", ehSpec{cies: []ehCIE{{3, "zR", 0x1b}}, fdes: basic}, nil, []Range{r(0x1c00, 0x2000)})
	check("udata4 absptr", ehSpec{cies: []ehCIE{{1, "zR", 0x03}}, fdes: basic}, nil, []Range{r(0x1c00, 0x2000)})
	check("sdata4 absptr", ehSpec{cies: []ehCIE{{1, "zR", 0x0b}}, fdes: basic}, nil, []Range{r(0x1c00, 0x2000)})
	check("udata8 pcrel", ehSpec{cies: []ehCIE{{1, "zR", 0x14}}, fdes: basic}, nil, []Range{r(0x1c00, 0x2000)})
	check("sdata8 pcrel", ehSpec{cies: []ehCIE{{1, "zR", 0x1c}}, fdes: basic}, nil, []Range{r(0x1c00, 0x2000)})
	check("two PT_LOADs", ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0x800}, {0, 0x1800, 0x400}}, two: true}, nil, []Range{r(0x1c00, 0x2000)})
	check("a zero-length FDE", ehSpec{cies: zR, fdes: append([]ehFDE{{0, 0x1e00, 0}}, basic...)}, nil, []Range{r(0x1c00, 0x2000)})
	// Four CIEs of different kinds (all augmentations, absptr/udata8/sdata8/pcrel),
	// FDEs in reverse order; a gap of 64 bytes and the end of the code.
	multi := ehSpec{
		cies: []ehCIE{{1, "zR", 0x1b}, {3, "zPLR", 0x04}, {1, "zRS", 0x1c}, {3, "zRB", 0x00}},
		fdes: []ehFDE{{3, 0x1a00, 0x200}, {2, 0x1800, 0x200}, {1, 0x1440, 0x3c0}, {0, 0x1000, 0x400}},
	}
	check("several CIEs", multi, nil, []Range{r(0x1400, 0x1440), r(0x1c00, 0x2000)})

	// Gaps of padding only and under 16 bytes are dropped, 16 bytes stay.
	nop6 := []byte{0x66, 0x0f, 0x1f, 0x44, 0, 0}
	gaps := ehSpec{
		cies: zR,
		fdes: []ehFDE{{0, 0x1000, 0x400}, {0, 0x1440, 0x3c0}, {0, 0x1808, 0x1f8}, {0, 0x1a40, 0x1c0}},
		patch: func(text []byte) {
			for i := 0x400; i < 0x440; i++ { // 0x1400: int3
				text[i] = 0xcc
			}
			for i := 0xa00; i < 0xa40; i += 6 { // 0x1a00: multi-byte nops
				copy(text[i:min(i+6, 0xa40)], nop6)
			}
			for i := 0xa3c; i < 0xa40; i++ {
				text[i] = 0x90
			}
		},
	}
	check("padding and short gaps", gaps, nil, []Range{r(0x1c00, 0x2000)})
	gaps.fdes[2] = ehFDE{0, 0x1810, 0x1f0}
	check("a gap of 16 bytes", gaps, nil, []Range{r(0x1800, 0x1810), r(0x1c00, 0x2000)})

	// What is refused is counted under its reason and gives nil.
	refused := func(name, why string, sp ehSpec, mod func(b []byte, lay ehLay)) {
		t.Helper()
		before := RefusalCount(why)
		if got := unsure(buildEH(sp, mod)); got != nil {
			t.Errorf("%s: %v, want nil", name, got)
		}
		if RefusalCount(why) != before+1 {
			t.Errorf("%s: not counted as %q", name, why)
		}
	}
	le := binary.LittleEndian
	noSections := func(b []byte, lay ehLay) { le.PutUint64(b[40:], 0); le.PutUint16(b[60:], 0) }
	refused("FDE across the PT_LOADs", "FDE code outside the segments", ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1400, 0x800}}, two: true}, nil)
	refused("range past the end of the address space", "FDE code outside the segments", ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0xffffffff}}}, nil)
	refused("less than half covered", "coverage under half", ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0x400}}}, nil)
	refused("unknown augmentation", "CIE", ehSpec{cies: []ehCIE{{1, "zRX", 0x1b}}, fdes: basic}, nil)
	refused("table cut off", "FDE table too large or truncated", ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0x800}, {0, 0x1800, 0x400}}},
		func(b []byte, lay ehLay) { noSections(b, lay); le.PutUint32(b[lay.hdrOff+8:], 1000) })
	refused("go binary", "go binary", ehSpec{cies: zR, fdes: basic}, func(b []byte, lay ehLay) { copy(b[lay.namesOff+17:], ".gopclntab\x00") })
	if t.Failed() {
		return
	}
	// A truly truncated file: the table is cut in the middle (no section headers).
	b, lay := buildEHL(ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0x800}, {0, 0x1800, 0x400}}}, noSections)
	before := RefusalCount("FDE table too large or truncated")
	if got := unsure(b[:lay.tableOff+12]); got != nil {
		t.Errorf("truncated table: %v, want nil", got)
	}
	if RefusalCount("FDE table too large or truncated") != before+1 {
		t.Error("the truncated table is not counted")
	}
	// More to read than the cap (4 MiB): a gap of 4.5 MiB of padding.
	big := ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0x580000}}, textSize: 10 << 20, fill: 0x90}
	refused("read cap", "read cap", big, nil)
}

func FuzzFSUnsure(f *testing.F) {
	zR := []ehCIE{{1, "zR", 0x1b}}
	f.Add(buildEH(ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0xc00}}}, nil))
	f.Add(buildEH(ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0xc00}}, two: true}, nil))
	f.Add(buildEH(ehSpec{
		cies: []ehCIE{{1, "zR", 0x1b}, {3, "zPLR", 0x04}, {1, "zRS", 0x1c}, {3, "zRB", 0x00}},
		fdes: []ehFDE{{3, 0x1a00, 0x200}, {2, 0x1800, 0x200}, {1, 0x1440, 0x3c0}, {0, 0x1000, 0x400}},
	}, nil))
	f.Add([]byte("\x7fELF\x02\x01\x01"))
	f.Fuzz(func(t *testing.T, b []byte) {
		check := func(what string, rs []Range) {
			var prev uint64
			for i, r := range rs {
				if r.Start >= r.End || r.End > uint64(len(b)) || i > 0 && r.Start < prev {
					t.Fatalf("%s: bad range %v in %v (file of %d bytes)", what, r, rs, len(b))
				}
				prev = r.End
			}
		}
		check("FSUnsure", fsUnsureOf(bytes.NewReader(b), int64(len(b))))
		data, unsure, _ := Analyze(bytes.NewReader(b), int64(len(b)))
		check("Analyze data", data)
		check("Analyze unsure", unsure)
		check("Ranges", ranges(bytes.NewReader(b), int64(len(b))))
	})
}
