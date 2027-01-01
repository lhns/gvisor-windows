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

// Layout of the synthetic oat file (oat-relative offsets are from oatdata):
//
//	file 0x0000  ELF header, program headers, .dynsym, .dynstr, .hash, .dynamic
//	file 0x1000  oatdata (va 0x101000): OatHeader, then the CodeInfos
//	file 0x3000  oatexec (va 0x102000, executable_offset 0x1000): trampolines, methods
//
// The RO segment maps file 0 at va 0x100000, so that vaddr != file offset.
const (
	oatFileData = 0x1000
	oatFileExec = 0x3000
	oatVAData   = 0x101000
	oatVAExec   = 0x102000
	oatExecOff  = 0x1000
)

// oatSpec is what the synthetic oat is built from; tests break one thing at a time.
type oatSpec struct {
	version    string
	isa        uint32
	sizes      []uint32 // code_size of each method
	tramps     bool
	zeroCIO    int  // index of the method whose code_info_offset is 0, or -1
	dirtyPad   bool // a nonzero byte in the padding before the first method
	lastWordAt int  // added to oatlastword
	shortText  int  // bytes cut off the end of the file
	tail       int  // zero bytes after the last method, inside the text
}

func goodOat() oatSpec {
	return oatSpec{version: "254\x00", isa: 6, sizes: []uint32{40, 21, 300}, tramps: true, zeroCIO: -1}
}

// codeInfoHeader encodes the 7 header fields of a CodeInfo as art's BitMemoryRegion
// varints: 7 nibbles LSB-first (a value up to 11 is the nibble, else 11+n and the
// value in n bytes after all nibbles, in field order).
func codeInfoHeader(fields [7]uint32) []byte {
	var bits []bool
	put := func(v uint64, n int) {
		for i := 0; i < n; i++ {
			bits = append(bits, v>>i&1 != 0)
		}
	}
	for _, v := range fields {
		switch {
		case v <= 11:
			put(uint64(v), 4)
		case v < 1<<8:
			put(12, 4)
		case v < 1<<16:
			put(13, 4)
		case v < 1<<24:
			put(14, 4)
		default:
			put(15, 4)
		}
	}
	for _, v := range fields {
		switch {
		case v <= 11:
		case v < 1<<8:
			put(uint64(v), 8)
		case v < 1<<16:
			put(uint64(v), 16)
		case v < 1<<24:
			put(uint64(v), 24)
		default:
			put(uint64(v), 32)
		}
	}
	out := make([]byte, (len(bits)+7)/8+8) // (more bytes follow a CodeInfo header)
	for i, b := range bits {
		if b {
			out[i/8] |= 1 << (i % 8)
		}
	}
	return out
}

// buildOat returns the file and the oat-relative code starts of the methods.
func buildOat(s oatSpec) ([]byte, []uint32) {
	le := binary.LittleEndian
	b := make([]byte, oatFileExec)
	copy(b, "\x7fELF\x02\x01\x01")
	le.PutUint16(b[16:], 3)
	le.PutUint16(b[18:], 62)
	le.PutUint64(b[32:], 64)
	le.PutUint16(b[54:], 56)
	le.PutUint16(b[56:], 3)
	ph := func(i int, typ, flags uint32, off, va, sz uint64) {
		p := b[64+56*i:]
		le.PutUint32(p, typ)
		le.PutUint32(p[4:], flags)
		le.PutUint64(p[8:], off)
		le.PutUint64(p[16:], va)
		le.PutUint64(p[32:], sz)
		le.PutUint64(p[40:], sz)
	}

	// Text: trampolines at exec+16k (k=1..7), 0xff between, then the methods.
	text := []byte{}
	pos := func() uint32 { return oatExecOff + uint32(len(text)) }
	if s.tramps {
		for k := 1; k <= 7; k++ {
			for pos() < oatExecOff+16*uint32(k) {
				text = append(text, 0xff)
			}
			text = append(text, 0x65, 0xff, 0x24, 0x25, byte(k), 1, 0, 0, 0xcc)
		}
	}
	var starts []uint32
	var cis [][]byte
	for i, size := range s.sizes {
		code := (pos() + 4 + 15) &^ 15
		for pos() < code-4 {
			text = append(text, 0)
		}
		ciOff := uint32(0x100 * (i + 1)) // oat-relative, in the RO part
		cio := code - ciOff
		if i == s.zeroCIO {
			cio = 0
		}
		var w [4]byte
		le.PutUint32(w[:], cio)
		text = append(text, w[:]...)
		starts = append(starts, code)
		for k := uint32(0); k < size; k++ {
			text = append(text, 0x90)
		}
		cis = append(cis, codeInfoHeader([7]uint32{200, size, 3, 0, 0, 0, 0}))
	}
	if s.dirtyPad {
		text[starts[0]-4-oatExecOff-1] = 1 // the last padding byte before the first header
	}

	text = append(text, make([]byte, s.tail)...)

	// OatHeader at oatdata.
	h := b[oatFileData:]
	copy(h, "oat\n")
	copy(h[4:], s.version)
	le.PutUint32(h[12:], s.isa)
	le.PutUint32(h[20:], 1) // dex_file_count
	le.PutUint32(h[32:], oatExecOff)
	if s.tramps {
		for k := 0; k < 7; k++ {
			le.PutUint32(h[36+4*k:], oatExecOff+16*uint32(k+1))
		}
	}
	for i, ci := range cis {
		copy(b[oatFileData+0x100*(i+1):], ci)
	}

	// Dynamic symbols (null, oatdata, oatexec, oatlastword), SysV hash, dynamic table.
	const symOff, strOff, hashOff, dynOff = 0x100, 0x200, 0x300, 0x400
	names := "\x00oatdata\x00oatexec\x00oatlastword\x00"
	copy(b[strOff:], names)
	last := uint64(oatVAExec) + uint64(len(text)) - 4 + uint64(s.lastWordAt)
	for i, v := range []struct {
		name uint32
		val  uint64
	}{{0, 0}, {1, oatVAData}, {9, oatVAExec}, {17, last}} {
		e := b[symOff+24*i:]
		le.PutUint32(e, v.name)
		if i > 0 {
			le.PutUint16(e[6:], 1)
		}
		le.PutUint64(e[8:], v.val)
	}
	le.PutUint32(b[hashOff:], 1) // nbucket
	le.PutUint32(b[hashOff+4:], 4)
	le.PutUint32(b[hashOff+8:], 1)  // bucket 0 -> symbol 1
	le.PutUint32(b[hashOff+16:], 2) // chain: 1 -> 2 -> 3 -> 0
	le.PutUint32(b[hashOff+20:], 3)
	const vaBase = 0x100000
	for i, d := range [][2]uint64{{6, vaBase + symOff}, {5, vaBase + strOff}, {4, vaBase + hashOff}, {0, 0}} {
		le.PutUint64(b[dynOff+16*i:], d[0])
		le.PutUint64(b[dynOff+16*i+8:], d[1])
	}
	ph(0, 1, 4, 0, vaBase, 0x2000) // (ends where oatexec's va starts)
	ph(1, 1, 5, oatFileExec, oatVAExec, uint64(len(text)))
	ph(2, 2, 4, dynOff, vaBase+dynOff, 64)

	b = append(b, text...)
	if s.shortText > 0 {
		b = b[:len(b)-s.shortText]
	}
	return b, starts
}

func oatGaps(b []byte) []Range { return OatGaps(bytes.NewReader(b), int64(len(b))) }

// TestOatGaps: the gaps of a synthetic oat are the bytes before each method's code
// (zero padding and OatQuickMethodHeader) and the 0xff padding between trampolines.
func TestOatGaps(t *testing.T) {
	// exec-relative [lo, hi): 7 trampolines at 16k..16k+9, methods at 128, 176, 208
	// (sizes 40, 21, 300; next code = align16(code + size + 4)); text ends at 508.
	rel := [][2]uint64{{0, 16}, {25, 32}, {41, 48}, {57, 64}, {73, 80}, {89, 96}, {105, 112}, {121, 128}, {168, 176}, {197, 208}}
	var want []Range
	for _, r := range rel {
		want = append(want, Range{oatFileExec + r[0], oatFileExec + r[1]})
	}
	b, starts := buildOat(goodOat())
	if !reflect.DeepEqual(starts, []uint32{oatExecOff + 128, oatExecOff + 176, oatExecOff + 208}) {
		t.Fatalf("test oat: starts %v", starts)
	}
	if got := oatGaps(b); !reflect.DeepEqual(got, want) {
		t.Errorf("with trampolines: %v, want %v", got, want)
	}

	// An oat other than the primary boot oat has no trampolines: its first method
	// follows exec+0 directly (code at exec+16).
	s := goodOat()
	s.tramps = false
	b, starts = buildOat(s)
	if !reflect.DeepEqual(starts, []uint32{oatExecOff + 16, oatExecOff + 64, oatExecOff + 96}) {
		t.Fatalf("test oat without trampolines: starts %v", starts)
	}
	want = []Range{{oatFileExec, oatFileExec + 16}, {oatFileExec + 56, oatFileExec + 64}, {oatFileExec + 85, oatFileExec + 96}}
	if got := oatGaps(b); !reflect.DeepEqual(got, want) {
		t.Errorf("without trampolines: %v, want %v", got, want)
	}
}

// TestOatGapsReject: anything that does not check out returns nil (every byte stays
// code), and a file that is not an oat returns nil without a count.
func TestOatGapsReject(t *testing.T) {
	cases := []struct {
		name   string
		mod    func(*oatSpec)
		reason string
	}{
		{"wrong version", func(s *oatSpec) { s.version = "244\x00" }, "oat rejected, version"},
		{"wrong isa", func(s *oatSpec) { s.isa = 2 }, "oat rejected, isa"},
		{"zero code_info_offset", func(s *oatSpec) { s.zeroCIO = 1 }, "oat rejected, code_info_offset"},
		{"nonzero padding", func(s *oatSpec) { s.dirtyPad = true }, "oat rejected, padding"},
		{"chain overruns oatlastword", func(s *oatSpec) { s.lastWordAt = -16 }, "oat rejected, code_size"},
		{"chain stops short of oatlastword", func(s *oatSpec) { s.lastWordAt = 16 }, "oat rejected, text range"},
		{"bytes after the last method", func(s *oatSpec) { s.tail = 4 }, "oat rejected, closure"},
		{"truncated", func(s *oatSpec) { s.shortText = 100 }, ""},
	}
	for _, c := range cases {
		s := goodOat()
		c.mod(&s)
		b, _ := buildOat(s)
		before := RefusalCount(c.reason)
		if got := oatGaps(b); got != nil {
			t.Errorf("%s: %v, want nil", c.name, got)
		}
		if c.reason != "" && RefusalCount(c.reason) != before+1 {
			t.Errorf("%s: %q counted %d times, want 1 more than %d", c.name, c.reason, RefusalCount(c.reason), before)
		}
	}

	before := RefusalCount("oat parsed")
	b, _ := buildOat(goodOat())
	if oatGaps(b) == nil || RefusalCount("oat parsed") != before+1 {
		t.Errorf("a good oat: not parsed or not counted")
	}
	// Not an oat: no oat symbols (an ordinary ELF file) and not ELF at all.
	for _, b := range [][]byte{testELF(true, 0x400200), testELF(false, 0x400200), []byte("not an elf file")} {
		rej := RefusalCount("oat rejected, version") + RefusalCount("oat rejected, isa")
		if got := oatGaps(b); got != nil {
			t.Errorf("not an oat: %v, want nil", got)
		}
		if RefusalCount("oat rejected, version")+RefusalCount("oat rejected, isa") != rej {
			t.Errorf("not an oat: counted as a rejected oat")
		}
	}
}
