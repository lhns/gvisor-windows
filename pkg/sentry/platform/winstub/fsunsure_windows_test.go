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
	"reflect"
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

// TestFSUnsureSites: in the code that no FDE covers the bytes that decode as an
// %fs instruction, or as a syscall without a mov of a number before it, stay as
// they are (a table), and so does a real %fs instruction, which runs unpatched in
// native mode and through the debugger when it faults in rewrite mode. The code
// before it is patched as usual.
func TestFSUnsureSites(t *testing.T) {
	h := newHarness(t)
	mm := h.newMM()
	h.mapAt(mm, tlsBase, h.pages(tlsData(), 1), rw)
	fsLoad := []byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0} // mov %fs:0x28,%rax
	page := bytes.Repeat([]byte{0xcc}, pageSz)
	// The covered code: an %fs load into rdi, a syscall, a jump to the unsure part;
	// at 0x80 a syscall and a fault, where the unsure part jumps back.
	o := copy(page, fsLoad)
	o += copy(page[o:], []byte{0x48, 0x89, 0xc7})              // mov rdi,rax
	o += copy(page[o:], []byte{0xb8, 39, 0, 0, 0, 0x0f, 0x05}) // syscall 39
	page[o] = 0xe9
	binary.LittleEndian.PutUint32(page[o+1:], uint32(0x140-(o+5)))
	o = 0x80
	o += copy(page[o:], []byte{0xb8, 0xf4, 1, 0, 0, 0x0f, 0x05})                // syscall 500
	o += copy(page[o:], []byte{0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x80, 0x00}) // mov rax,[0x800000]
	// The table: bytes that decode as %fs instructions and as a syscall.
	o = 0x100
	o += copy(page[o:], bytes.Repeat([]byte{0x64, 0x8b, 0x00, 0x90}, 4))
	o += copy(page[o:], []byte{0x90, 0x90, 0x90, 0x7d, 0x1f, 0x0f, 0x05})
	o += copy(page[o:], fsLoad)
	copy(page[o:], []byte{0x64, 0x48, 0x8b, 0x00, 0x64, 0x8b, 0x00})
	// The real code after it: an %fs load, back to 0x80.
	o = 0x140
	o += copy(page[o:], fsLoad)
	o += copy(page[o:], []byte{0x48, 0x89, 0xc6}) // mov rsi,rax
	page[o] = 0xe9
	binary.LittleEndian.PutUint32(page[o+1:], uint32(0x80-(o+5)))
	orig := append([]byte(nil), page...)
	fr := h.pages(page, 1)
	unsure := []hostarch.AddrRange{{Start: textBase + 0x100, End: textBase + 0x200}}
	if err := mm.as.(*addressSpace).MapFileText(textBase, h.mf, fr, rx, false, nil, unsure); err != nil {
		t.Fatalf("MapFileText: %v", err)
	}
	b, ok := mm.as.(*addressSpace).readStub(textBase, pageSz)
	if !ok {
		t.Fatal("cannot read the text")
	}
	if !bytes.Equal(b[0x100:0x200], orig[0x100:0x200]) {
		t.Errorf("the unsure range changed:\n% x\nwant\n% x", b[0x100:0x200], orig[0x100:0x200])
	}
	if bytes.Equal(b[0x80:0x87], orig[0x80:0x87]) {
		t.Errorf("the syscall in the covered code is not patched: % x", b[0x80:0x87])
	}
	if h.p.fsRewrite && bytes.Equal(b[:len(fsLoad)], orig[:len(fsLoad)]) {
		t.Errorf("the %%fs load in the covered code is not patched: % x", b[:len(fsLoad)])
	}
	c := h.p.NewContext(pkgcontext.Background())
	defer c.Release()
	ac := newAC(textBase, 0)
	ac.StateData().Regs.Fs_base = tlsBase
	for _, want := range []uint64{39, 500} {
		if nr := h.syscall(c, mm, ac); nr != want {
			t.Fatalf("syscall %d, want %d", nr, want)
		}
	}
	if got := ac.StateData().Regs.Rdi; got != 0x1111 {
		t.Fatalf("%%fs:0x28 in the covered code = %#x, want 0x1111", got)
	}
	if got := ac.StateData().Regs.Rsi; got != 0x1111 {
		t.Fatalf("%%fs:0x28 in the unsure range = %#x, want 0x1111", got)
	}
	res := h.sw(c, mm, ac)
	if res.err != platform.ErrContextSignal || res.si.Addr() != 0x800000 {
		t.Fatalf("got %v (si %+v), want the fault at 0x800000", res.err, res.si)
	}
}
