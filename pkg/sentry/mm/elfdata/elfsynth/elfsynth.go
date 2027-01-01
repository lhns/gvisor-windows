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

// Package elfsynth builds small x86-64 ELF files with a .gnu_debugdata section
// (Android's mini debug info: an xz-compressed ELF with a .symtab) for tests of
// elfdata.DebugGaps, of the scanner that uses its ranges and of the parity case
// gs_zero_pad. It is test support: nothing in the Sentry imports it.
package elfsynth

import (
	"bytes"
	"encoding/binary"

	"github.com/ulikunitz/xz"
)

// Layout of Outer: one R E PT_LOAD maps file [TextOff, TextOff+len(text)) at TextVA
// (so vaddr != file offset), .text is that range; the section headers and
// .gnu_debugdata follow it.
const (
	TextOff = 0x1000
	TextVA  = 0x402000
)

// Func is a symbol of the inner .symtab; Value is a virtual address in the outer file.
type Func struct {
	Value, Size uint64
	Type        byte // ELF symbol type (2 = FUNC)
}

// Sym returns a FUNC symbol at text offset off.
func Sym(off, size uint64) Func { return Func{TextVA + off, size, 2} }

// Inner returns an ELF with .symtab, .strtab and .shstrtab holding funcs.
func Inner(funcs []Func) []byte {
	le := binary.LittleEndian
	strtab := []byte{0}
	symtab := make([]byte, 24*(len(funcs)+1))
	for i, f := range funcs {
		e := symtab[24*(i+1):]
		le.PutUint32(e, uint32(len(strtab)))
		strtab = append(strtab, 'f', byte('0'+i%10), 0)
		e[4] = 1<<4 | f.Type&15 // STB_GLOBAL
		le.PutUint16(e[6:], 1)
		le.PutUint64(e[8:], f.Value)
		le.PutUint64(e[16:], f.Size)
	}
	shstr := []byte("\x00.symtab\x00.strtab\x00.shstrtab\x00")
	b := make([]byte, 64)
	copy(b, "\x7fELF\x02\x01\x01")
	le.PutUint16(b[16:], 1) // ET_REL
	le.PutUint16(b[18:], 62)
	le.PutUint16(b[58:], 64)
	symOff := len(b)
	b = append(b, symtab...)
	strOff := len(b)
	b = append(b, strtab...)
	shstrOff := len(b)
	b = append(b, shstr...)
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	le.PutUint64(b[40:], uint64(len(b)))
	le.PutUint16(b[60:], 4)
	le.PutUint16(b[62:], 3)
	sh := make([]byte, 4*64)
	section := func(i int, name, typ uint32, off, size, link, ent uint64) {
		s := sh[64*i:]
		le.PutUint32(s, name)
		le.PutUint32(s[4:], typ)
		le.PutUint64(s[24:], off)
		le.PutUint64(s[32:], size)
		le.PutUint32(s[40:], uint32(link))
		le.PutUint64(s[56:], ent)
	}
	section(1, 1, 2, uint64(symOff), uint64(len(symtab)), 2, 24) // .symtab
	section(2, 9, 3, uint64(strOff), uint64(len(strtab)), 0, 0)  // .strtab
	section(3, 17, 3, uint64(shstrOff), uint64(len(shstr)), 0, 0)
	return append(b, sh...)
}

// Xz returns b compressed as xz (a small dictionary: the writer allocates it).
func Xz(b []byte) []byte {
	var out bytes.Buffer
	w, err := xz.WriterConfig{DictCap: 1 << 16}.NewWriter(&out)
	if err != nil {
		panic(err)
	}
	if _, err := w.Write(b); err != nil {
		panic(err)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return out.Bytes()
}

// Outer returns the outer ELF file: text in the R E segment and debugdata (already
// compressed, or whatever a test wants to put there) as .gnu_debugdata.
func Outer(text, debugdata []byte) []byte {
	le := binary.LittleEndian
	b := make([]byte, TextOff)
	copy(b, "\x7fELF\x02\x01\x01")
	le.PutUint16(b[16:], 3) // ET_DYN
	le.PutUint16(b[18:], 62)
	le.PutUint64(b[32:], 64)
	le.PutUint16(b[54:], 56)
	le.PutUint16(b[56:], 1)
	le.PutUint16(b[58:], 64)
	p := b[64:]
	le.PutUint32(p, 1) // PT_LOAD
	le.PutUint32(p[4:], 5)
	le.PutUint64(p[8:], TextOff)
	le.PutUint64(p[16:], TextVA)
	le.PutUint64(p[32:], uint64(len(text)))
	le.PutUint64(p[40:], uint64(len(text)))
	le.PutUint64(p[48:], 0x1000)
	b = append(b, text...)
	ddOff := len(b)
	b = append(b, debugdata...)
	shstr := []byte("\x00.text\x00.gnu_debugdata\x00.shstrtab\x00")
	shstrOff := len(b)
	b = append(b, shstr...)
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	le.PutUint64(b[40:], uint64(len(b)))
	le.PutUint16(b[60:], 4)
	le.PutUint16(b[62:], 3)
	sh := make([]byte, 4*64)
	section := func(i int, name, typ uint32, flags, addr, off, size uint64) {
		s := sh[64*i:]
		le.PutUint32(s, name)
		le.PutUint32(s[4:], typ)
		le.PutUint64(s[8:], flags)
		le.PutUint64(s[16:], addr)
		le.PutUint64(s[24:], off)
		le.PutUint64(s[32:], size)
	}
	section(1, 1, 1, 6, TextVA, TextOff, uint64(len(text))) // .text: ALLOC|EXEC
	section(2, 7, 1, 0, 0, uint64(ddOff), uint64(len(debugdata)))
	section(3, 22, 3, 0, 0, uint64(shstrOff), uint64(len(shstr)))
	return append(b, sh...)
}

// Text is the text of the scenario of ADR 0089: 384 bytes at text offset 0.
//
//	f1 at 0:   112 nops, ret        (size 113)
//	           15 zero bytes        (the odd fill that a linear decode reads as `00 65 48`)
//	f2 at 128: mov %gs:0xd8,%rax; ret, int3 fill (size 10)
//	f3 at 256: 15 nops, ret, int3 fill (size 16)
//
// Funcs are the sized symbols of f1..f3. The gap is [F1End, F2) in text offsets.
const (
	F1End = 113
	F2    = 128
	F3    = 256
)

// Text returns the bytes of the scenario.
func Text() []byte {
	t := bytes.Repeat([]byte{0xcc}, 384)
	for i := 0; i < F1End-1; i++ {
		t[i] = 0x90
	}
	t[F1End-1] = 0xc3
	for i := F1End; i < F2; i++ {
		t[i] = 0
	}
	copy(t[F2:], []byte{0x65, 0x48, 0x8b, 0x04, 0x25, 0xd8, 0, 0, 0, 0xc3})
	for i := F3; i < F3+15; i++ {
		t[i] = 0x90
	}
	t[F3+15] = 0xc3
	return t
}

// Funcs returns the symbols of f1..f3 of Text.
func Funcs() []Func { return []Func{Sym(0, F1End), Sym(F2, 10), Sym(F3, 16)} }
