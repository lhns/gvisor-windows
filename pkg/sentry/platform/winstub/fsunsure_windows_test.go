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
	"reflect"
	"slices"
	"testing"

	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/mm/elfdata"
	"gvisor.dev/gvisor/pkg/sentry/platform"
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
	unsure := func(b []byte) []elfdata.Range { return elfdata.FSUnsure(bytes.NewReader(b), int64(len(b))) }
	le := binary.LittleEndian
	if got, want := unsure(ehELF(nil)), []elfdata.Range{{Start: 0x2c0, End: 0x300}}; !reflect.DeepEqual(got, want) {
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
		{"not an ELF file", func(b []byte) { b[0] = 0; noSections(b); noEHFrame(b) }, false},
	} {
		b := ehELF(tc.mod)
		before := elfdata.RefusalCount("lazy: no sections and no .eh_frame_hdr")
		data, unsure, lazy := elfdata.Analyze(bytes.NewReader(b), int64(len(b)))
		if lazy != tc.lazy {
			t.Errorf("%s: lazy = %v, want %v", tc.name, lazy, tc.lazy)
		}
		if n := elfdata.RefusalCount("lazy: no sections and no .eh_frame_hdr") - before; (n == 1) != tc.lazy || n > 1 {
			t.Errorf("%s: counted %d times", tc.name, n)
		}
		if lazy && (data != nil || unsure != nil) {
			t.Errorf("%s: lazy with ranges %v %v", tc.name, data, unsure)
		}
	}
}

// unsurePage is a page of text for the tests of the code/data rule: covered code
// at 0 (an %fs load into rdi, syscall 39, a jump to 0x700), a table of random bytes
// at 0x100-0x600 in the unsure range [0x100,0x800), with an %fs load, a
// `mov $60,%eax; syscall`, a bare syscall and a short %fs load embedded (they look
// like data around them, see makeTable), nops, then real code in the unsure range
// at 0x700: an %fs load into rsi, syscall 500 and a fault at 0x800000.
type unsurePage struct {
	page []byte
	tab  []byte // the table
}

const (
	unsureLo, unsureHi = 0x100, 0x800
	tabOff, tabLen     = 0x100, 0x500
)

// sitesAt reports whether scanning code finds a site (syscall or %fs instruction)
// at each of offs: the decoder is in step with the embedded instructions.
func sitesAt(code []byte, offs ...int) bool { return sitesAtStops(code, nil, offs...) }

// sitesAtStops is sitesAt for a scan with forced decoder boundaries.
func sitesAtStops(code []byte, stops []int, offs ...int) bool {
	have := map[int]bool{}
	for _, s := range scanText(code, 0, true, stops).sites {
		have[s.off] = true
	}
	for _, o := range offs {
		if !have[o] {
			return false
		}
	}
	return true
}

func newUnsurePage(t *testing.T) unsurePage {
	t.Helper()
	var u unsurePage
	u.tab = makeTable(t, tabLen, []tableEmbed{
		{0x100, embFSLoad, 0, len(embFSLoad)},
		{0x200, embMovSyscall, 5, 2},
		{0x300, embSyscall, 0, 2},
		{0x400, embFSShort, 0, len(embFSShort)},
	}, func(tab []byte) bool {
		// Without the rule the table would be patched: its sites are decoded.
		return sitesAt(unsurePageOf(tab), tabOff+0x100, tabOff+0x205, tabOff+0x300, tabOff+0x400)
	})
	u.page = unsurePageOf(u.tab)
	return u
}

func unsurePageOf(tab []byte) []byte {
	fsLoad := []byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0} // mov %fs:0x28,%rax
	page := bytes.Repeat([]byte{0xcc}, pageSz)
	o := copy(page, fsLoad)
	o += copy(page[o:], []byte{0x48, 0x89, 0xc7})              // mov rdi,rax
	o += copy(page[o:], []byte{0xb8, 39, 0, 0, 0, 0x0f, 0x05}) // syscall 39
	page[o] = 0xe9
	binary.LittleEndian.PutUint32(page[o+1:], uint32(0x700-(o+5)))
	copy(page[tabOff:], tab)
	copy(page[tabOff+tabLen:unsureHi], bytes.Repeat([]byte{0x90}, unsureHi-tabOff-tabLen))
	o = 0x700
	o += copy(page[o:], fsLoad)
	o += copy(page[o:], []byte{0x48, 0x89, 0xc6})                               // mov rsi,rax
	o += copy(page[o:], []byte{0xb8, 0xf4, 1, 0, 0, 0x0f, 0x05})                // syscall 500
	o += copy(page[o:], []byte{0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x80, 0x00}) // mov rax,[0x800000]
	return page
}

// run executes the page from its start: the syscalls 39 and 500 and the fault, with
// the %fs loads of the covered and of the unsure code returning the TLS value.
func (u unsurePage) run(h *harness, mm *testMM) {
	h.t.Helper()
	c := h.p.NewContext(pkgcontext.Background())
	defer c.Release()
	ac := newAC(textBase, 0)
	ac.StateData().Regs.Fs_base = tlsBase
	for _, want := range []uint64{39, 500} {
		if nr := h.syscall(c, mm, ac); nr != want {
			h.t.Fatalf("syscall %d, want %d", nr, want)
		}
	}
	if got := ac.StateData().Regs.Rdi; got != 0x1111 {
		h.t.Fatalf("%%fs:0x28 in the covered code = %#x, want 0x1111", got)
	}
	if got := ac.StateData().Regs.Rsi; got != 0x1111 {
		h.t.Fatalf("%%fs:0x28 in the unsure range = %#x, want 0x1111", got)
	}
	res := h.sw(c, mm, ac)
	if res.err != platform.ErrContextSignal || res.si.Addr() != 0x800000 {
		h.t.Fatalf("got %v (si %+v), want the fault at 0x800000", res.err, res.si)
	}
}

// mapUnsure maps the page with its unsure range, or without, and returns the text.
func (u unsurePage) mapUnsure(h *harness, mm *testMM, with bool) []byte {
	h.t.Helper()
	var unsure []hostarch.AddrRange
	if with {
		unsure = []hostarch.AddrRange{{Start: textBase + unsureLo, End: textBase + unsureHi}}
	}
	if err := mm.as.(*addressSpace).MapFileText(textBase, h.mf, h.pages(u.page, 1), rx, false, nil, unsure); err != nil {
		h.t.Fatalf("MapFileText: %v", err)
	}
	b, ok := mm.as.(*addressSpace).readStub(textBase, pageSz)
	if !ok {
		h.t.Fatal("cannot read the text")
	}
	return b
}

// TestFSUnsureSites: in the code that no FDE covers, a table of random bytes with
// bytes that decode as syscall and %fs instructions stays as it is in every mode,
// while the real syscall and %fs instruction next to it (no bad bytes around them)
// are patched and run, as is the covered code.
func TestFSUnsureSites(t *testing.T) {
	h := newHarness(t)
	mm := h.newMM()
	h.mapAt(mm, tlsBase, h.pages(tlsData(), 1), rw)
	u := newUnsurePage(t)
	b := u.mapUnsure(h, mm, true)
	if !bytes.Equal(b[tabOff:tabOff+tabLen], u.tab) {
		t.Errorf("the table changed:\n% x\nwant\n% x", b[tabOff:tabOff+tabLen], u.tab)
	}
	if bytes.Equal(b[12:19], u.page[12:19]) {
		t.Errorf("the syscall in the covered code is not patched: % x", b[12:19])
	}
	if bytes.Equal(b[0x70c:0x713], u.page[0x70c:0x713]) {
		t.Errorf("the syscall in the unsure range's code is not patched: % x", b[0x70c:0x713])
	}
	if h.p.fsRewrite && (bytes.Equal(b[:9], u.page[:9]) || bytes.Equal(b[0x700:0x709], u.page[0x700:0x709])) {
		t.Errorf("an %%fs load in code is not patched: % x ... % x", b[:9], b[0x700:0x709])
	}
	u.run(h, mm)
}

// TestFSUnsureCache: the same bytes mapped with and without the unsure range are
// patched differently, and each result comes back from the text cache.
func TestFSUnsureCache(t *testing.T) {
	h := newHarness(t)
	u := newUnsurePage(t)
	for i, with := range []bool{true, false, true, false, true} {
		b := u.mapUnsure(h, h.newMM(), with)
		same := bytes.Equal(b[tabOff:tabOff+tabLen], u.tab)
		if same != with {
			t.Fatalf("mapping %d (unsure range %v): the table is unchanged: %v", i, with, same)
		}
	}
}

// TestFSUnsureSeams: a table across three pages mapped one page at a time, the
// highest first (reseam and fixHead repatch the seams, with the unsure range of
// each piece) stays as it is. The embedded sites are away from the seams (more than
// 128 bytes): the sites near a seam are TestFSUnsurePieceEdge's.
func TestFSUnsureSeams(t *testing.T) {
	const size = 0x2e00 // the table: [0x100,0x2f00)
	tab := makeTable(t, size, []tableEmbed{
		{0x400, embMovSyscall, 5, 2},
		{0x1700, embFSLoad, 0, len(embFSLoad)},
		{0x2400, embSyscall, 0, 2},
	}, func(tab []byte) bool {
		text := make([]byte, 3*pageSz)
		copy(text[0x100:], tab)
		return sitesAt(text, 0x100+0x405, 0x100+0x1700, 0x100+0x2400)
	})
	text := make([]byte, 3*pageSz)
	copy(text, []byte{0xb8, 39, 0, 0, 0, 0x0f, 0x05}) // real code: syscall 39
	copy(text[0x100:], tab)
	text[0x2f00] = 0xc3
	h := newHarness(t)
	check := func(mm *testMM, lo int, what string) {
		t.Helper()
		b, ok := mm.as.(*addressSpace).readStub(textBase+uint64(lo), 3*pageSz-lo)
		if !ok {
			t.Fatalf("%s: cannot read the text", what)
		}
		from := max(0x100, lo)
		if !bytes.Equal(b[from-lo:0x2f00-lo], text[from:0x2f00]) {
			t.Fatalf("%s: the table changed", what)
		}
	}
	for i := 0; i < 2; i++ { // (the second space takes the patches from the cache)
		mm := h.newMM()
		for p := 2; p >= 0; p-- {
			lo, hi := max(0x100, p*pageSz), min(0x2f00, (p+1)*pageSz)
			unsure := []hostarch.AddrRange{{Start: hostarch.Addr(textBase + lo), End: hostarch.Addr(textBase + hi)}}
			if err := mm.as.(*addressSpace).MapFileText(hostarch.Addr(textBase+p*pageSz), h.mf, h.pages(text[p*pageSz:(p+1)*pageSz], 1), rx, false, nil, unsure); err != nil {
				t.Fatalf("MapFileText(page %d): %v", p, err)
			}
			check(mm, p*pageSz, fmt.Sprintf("space %d after mapping page %d", i, p))
		}
		b, _ := mm.as.(*addressSpace).readStub(textBase, 7)
		if bytes.Equal(b, text[:7]) {
			t.Errorf("space %d: the syscall of the real code at 0 is not patched", i)
		}
	}
}

// TestFSUnsureFault: an %fs instruction in a table-like range runs through the
// debugger in rewrite mode (the base is zero there), also after the piece lost its
// first page (the range is looked up by the piece's new start).
func TestFSUnsureFault(t *testing.T) {
	const size = 0x700 // the table: [0x1100,0x1800) of two pages
	fsLoad := []byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0}
	// After the load: mov rdi,rax and a jump to code outside the range.
	emb := append(append([]byte(nil), fsLoad...), 0x48, 0x89, 0xc7, 0xe9)
	end := pageSz + 0x100 + 0x300 + len(emb) + 4
	emb = binary.LittleEndian.AppendUint32(emb, uint32(pageSz+0xc00-end))
	tab := makeTable(t, size, []tableEmbed{{0x300, emb, 0, len(fsLoad)}}, nil)
	h := newHarness(t)
	text := make([]byte, 2*pageSz)
	copy(text[pageSz+0x100:], tab)
	o := pageSz + 0xc00 // syscall 39, a fault
	o += copy(text[o:], []byte{0xb8, 39, 0, 0, 0, 0x0f, 0x05})
	copy(text[o:], []byte{0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x80, 0x00}) // mov rax,[0x800000]
	fr := h.pages(text, 2)
	mm := h.newMM()
	h.mapAt(mm, tlsBase, h.pages(tlsData(), 1), rw)
	unsure := []hostarch.AddrRange{{Start: textBase + pageSz + 0x100, End: textBase + pageSz + 0x800}}
	if err := mm.as.(*addressSpace).MapFileText(textBase, h.mf, fr, rx, false, nil, unsure); err != nil {
		t.Fatalf("MapFileText: %v", err)
	}
	run := func(what string) {
		t.Helper()
		c := h.p.NewContext(pkgcontext.Background())
		defer c.Release()
		ac := newAC(textBase+pageSz+0x100+0x300, 0)
		ac.StateData().Regs.Fs_base = tlsBase
		if nr := h.syscall(c, mm, ac); nr != 39 {
			t.Fatalf("%s: syscall %d, want 39", what, nr)
		}
		if got := ac.StateData().Regs.Rdi; got != 0x1111 {
			t.Fatalf("%s: %%fs:0x28 = %#x, want 0x1111", what, got)
		}
		if res := h.sw(c, mm, ac); res.err != platform.ErrContextSignal || res.si.Addr() != 0x800000 {
			t.Fatalf("%s: got %v (si %+v), want the fault at 0x800000", what, res.err, res.si)
		}
	}
	run("whole piece")
	mm.as.Unmap(textBase, pageSz)
	run("after the unmap of the first page")
}

// The page of TestFSUnsureResync: two ranges no FDE covers, [rsLo1,rsHi1) and
// [rsLo2,rsHi2), each a table ending in `48 b8` (movabs $imm64,%rax: the decoder
// takes the 8 bytes after it) followed by the code of a function: at rsHi1
// `mov $39,%eax; syscall; jmp rsHi2`, at rsHi2 an %fs load into rdi, syscall 500 and
// a fault at 0x800000. The movabs swallows the syscall and the %fs load.
const (
	rsLo1, rsHi1 = 0x100, 0x200
	rsLo2, rsHi2 = 0x300, 0x400
)

var resyncStops = []int{rsHi1, rsHi2}

func resyncPageOf(tab1, tab2 []byte) []byte {
	fsLoad := []byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0} // mov %fs:0x28,%rax
	page := bytes.Repeat([]byte{0xcc}, pageSz)
	copy(page[rsLo1:], tab1)
	copy(page[rsLo2:], tab2)
	o := rsHi1
	o += copy(page[o:], []byte{0xb8, 39, 0, 0, 0, 0x0f, 0x05}) // syscall 39
	page[o] = 0xe9
	binary.LittleEndian.PutUint32(page[o+1:], uint32(rsHi2-(o+5)))
	o = rsHi2
	o += copy(page[o:], fsLoad)
	o += copy(page[o:], []byte{0x48, 0x89, 0xc7})                          // mov rdi,rax
	o += copy(page[o:], []byte{0xb8, 0xf4, 1, 0, 0, 0x0f, 0x05})           // syscall 500
	copy(page[o:], []byte{0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x80, 0x00}) // mov rax,[0x800000]
	return page
}

// TestFSUnsureResync: the end of a table can decode as an instruction that runs into
// the function after the range and swallows its first instructions, a real syscall
// and %fs load among them. The decoder resumes at the end of each range (scanText's
// stops), so both are found, patched before anything runs (an unpatched syscall
// would enter the NT kernel), and run; the tables stay as they are.
func TestFSUnsureResync(t *testing.T) {
	end := []byte{0x48, 0xb8}
	cc := bytes.Repeat([]byte{0xcc}, 0x100)
	// Tables that make the decoder miss the sites without the stops.
	tab := func(site int, other func(tab []byte) []byte) []byte {
		return append(makeTable(t, 0xfe, nil, func(tab []byte) bool {
			p := other(append(slices.Clone(tab), end...))
			return !sitesAt(p, site) && sitesAtStops(p, resyncStops, site)
		}), end...)
	}
	tab1 := tab(rsHi1+5, func(tab []byte) []byte { return resyncPageOf(tab, cc) })
	tab2 := tab(rsHi2, func(tab []byte) []byte { return resyncPageOf(cc, tab) })
	page := resyncPageOf(tab1, tab2)
	if sitesAt(page, rsHi1+5) || sitesAt(page, rsHi2) {
		t.Fatal("the test page does not swallow the sites without the stops")
	}
	if !sitesAtStops(page, resyncStops, rsHi1+5, rsHi2) {
		t.Fatal("the test page does not show the sites with the stops")
	}
	h := newHarness(t)
	unsure := []hostarch.AddrRange{
		{Start: textBase + rsLo1, End: textBase + rsHi1},
		{Start: textBase + rsLo2, End: textBase + rsHi2},
	}
	for i := 0; i < 2; i++ { // (the second space takes the patches from the cache)
		mm := h.newMM()
		h.mapAt(mm, tlsBase, h.pages(tlsData(), 1), rw)
		as := mm.as.(*addressSpace)
		if err := as.MapFileText(textBase, h.mf, h.pages(page, 1), rx, false, nil, unsure); err != nil {
			t.Fatalf("MapFileText: %v", err)
		}
		b, ok := as.readStub(textBase, pageSz)
		if !ok {
			t.Fatal("cannot read the text")
		}
		// Before anything runs: an unpatched syscall enters NT, the tripwire kills.
		if bytes.Equal(b[rsHi1:rsHi1+7], page[rsHi1:rsHi1+7]) {
			t.Fatalf("space %d: the syscall after the first table is not patched: % x", i, b[rsHi1:rsHi1+7])
		}
		if h.p.fsRewrite && bytes.Equal(b[rsHi2:rsHi2+9], page[rsHi2:rsHi2+9]) {
			t.Fatalf("space %d: the %%fs load after the second table is not patched: % x", i, b[rsHi2:rsHi2+9])
		}
		if !bytes.Equal(b[rsLo1:rsHi1], tab1) || !bytes.Equal(b[rsLo2:rsHi2], tab2) {
			t.Fatalf("space %d: a table changed", i)
		}
		c := h.p.NewContext(pkgcontext.Background())
		ac := newAC(textBase+rsHi1, 0)
		ac.StateData().Regs.Fs_base = tlsBase
		for _, want := range []uint64{39, 500} {
			if nr := h.syscall(c, mm, ac); nr != want {
				t.Fatalf("space %d: syscall %d, want %d", i, nr, want)
			}
		}
		if got := ac.StateData().Regs.Rdi; got != 0x1111 {
			t.Fatalf("space %d: %%fs:0x28 = %#x, want 0x1111", i, got)
		}
		if res := h.sw(c, mm, ac); res.err != platform.ErrContextSignal || res.si.Addr() != 0x800000 {
			t.Fatalf("space %d: got %v (si %+v), want the fault at 0x800000", i, res.err, res.si)
		}
		c.Release()
	}
}

// The table of TestFSUnsurePieceEdge, over two pages.
const peLo, peHi = 0x100, 0x1f00

var peEmbeds = []tableEmbed{
	{0xfd0 - peLo, embSyscall, 0, 2},
	{0xfe0 - peLo, embFSLoad, 0, len(embFSLoad)},
	{0xffc - peLo, embFSLoad, 0, len(embFSLoad)}, // split by the seam
	{0x1020 - peLo, embSyscall, 0, 2},
	{0x1040 - peLo, embFSLoad, 0, len(embFSLoad)},
}

// peEdgeJudged reports whether patchCode judges the embedded sites of the table as
// data in every way the two pieces can arrive (it applies dataAround to the buffers
// patchText and reseam give it, taking the original tail below as its last 128
// bytes).
func peEdgeJudged(tab []byte) bool {
	text := make([]byte, 2*pageSz)
	copy(text[peLo:], tab)
	const w = dataWindow
	look := func(buf []byte, lo, hi, off, n int, cutLo, cutHi bool) bool {
		return dataAround(buf, lo, hi, off, off+n, cutLo, cutHi, n > 2)
	}
	if p := splitFSAt(text[:pageSz], scanText(text[:pageSz], 0, true, nil).end15); p != 0xffc {
		return false // the decoder is not in step with the split %fs load
	}
	for _, e := range peEmbeds[:2] { // below the seam
		below, n := e.off+peLo, e.n
		// The lower piece first; the higher one first (its head is above).
		if !look(text[:pageSz], peLo, pageSz, below, n, false, true) ||
			!look(append(slices.Clone(text[:pageSz]), text[pageSz:pageSz+w+16]...), peLo, pageSz+w+16, below, n, false, true) {
			return false
		}
	}
	for _, e := range peEmbeds[3:] { // above the seam
		above, n := e.off+peLo, e.n
		// The higher piece first; the lower one first (its tail is below); reseam.
		if !look(text[pageSz:], 0, peHi-pageSz, above-pageSz, n, true, false) ||
			!look(text[pageSz-w:], 0, w+peHi-pageSz, above-pageSz+w, n, true, false) ||
			!look(text[pageSz-w:pageSz+576], 0, w+peHi-pageSz, above-pageSz+w, n, true, false) {
			return false
		}
	}
	return true
}

// TestFSUnsurePieceEdge: a table across the seam of two pieces, with a syscall look-alike
// and an %fs load within 128 bytes below the seam, the same above it and an %fs load
// split by the seam, stays as it is, whichever piece is mapped first and also when the
// patches come from the text cache. The side of a site that ends at the seam is
// short: it needs one bad instruction for a syscall and none for an %fs
// instruction (dataAround), where the piece above or below is mapped already, its
// bytes make the side full. The table is chosen so that the rule holds at each of the
// ways the pieces arrive (peEdgeJudged), which is the rule's limit: a table with no
// bad instruction in the 40 bytes next to the seam would be patched.
func TestFSUnsurePieceEdge(t *testing.T) {
	tab := makeTable(t, peHi-peLo, peEmbeds, peEdgeJudged)
	text := make([]byte, 2*pageSz)
	copy(text[peLo:], tab)
	h := newHarness(t)
	for _, order := range [][]int{{0, 1}, {1, 0}} {
		for i := 0; i < 2; i++ { // (the second space takes the patches from the cache)
			mm := h.newMM()
			as := mm.as.(*addressSpace)
			var mapped []int
			for _, p := range order {
				lo, hi := max(peLo, p*pageSz), min(peHi, (p+1)*pageSz)
				unsure := []hostarch.AddrRange{{Start: hostarch.Addr(textBase + lo), End: hostarch.Addr(textBase + hi)}}
				if err := as.MapFileText(hostarch.Addr(textBase+p*pageSz), h.mf, h.pages(text[p*pageSz:(p+1)*pageSz], 1), rx, false, nil, unsure); err != nil {
					t.Fatalf("MapFileText(page %d): %v", p, err)
				}
				mapped = append(mapped, p)
				for _, q := range mapped {
					lo, hi := max(peLo, q*pageSz), min(peHi, (q+1)*pageSz)
					b, ok := as.readStub(textBase+uint64(lo), hi-lo)
					if !ok {
						t.Fatalf("order %v space %d: cannot read page %d", order, i, q)
					}
					for k := range b {
						if b[k] != text[lo+k] {
							t.Fatalf("order %v space %d after mapping page %d: the table changed in page %d at %#x (%#x, was %#x)", order, i, p, q, lo+k, b[k], text[lo+k])
						}
					}
				}
			}
		}
	}
}

// TestScanCacheStops: scans of the same bytes with other stops are other scans.
func TestScanCacheStops(t *testing.T) {
	var c scanCache
	code := swallowCode()
	plain, cut := c.scan(code, 0, true, nil), c.scan(code, 0, true, []int{18})
	if plain == cut || len(plain.sites) != 0 || len(cut.sites) != 1 {
		t.Fatalf("scans without and with the stop: %d and %d sites (same scan %v)", len(plain.sites), len(cut.sites), plain == cut)
	}
	if c.scan(code, 0, true, nil) != plain || c.scan(code, 0, true, []int{18}) != cut {
		t.Error("a scan with the same bytes and stops is not served from the cache")
	}
	if other := c.scan(code, 0, true, []int{16}); other == cut || other == plain {
		t.Error("a scan with other stops was served from another entry")
	}
}
