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
	"testing"
)

// Layout of the test module file (file offsets equal virtual addresses):
//
//	[0,0x2000)       R   segment: headers, dynamic table, hash table, symbols, strings, rodata
//	[0x2000,0x3000)  R E segment: the module's text
//	0x600..0x700     the module's rodata; 0xa00 and 0xb00: places for its HMAC
const (
	modTextOff, modTextLen     = 0x2000, 0x180
	modRodataOff, modRodataLen = 0x600, 0x100
)

var modSyms = []string{symTextStart, symTextEnd, symRodataStart, symRodataEnd}

// moduleELF builds a shared object that exports the module bounds. gnu selects
// DT_GNU_HASH over DT_HASH; hashAt lists the offsets where the module's HMAC is
// written (in the R segment).
func moduleELF(gnu bool, hashAt ...uint64) []byte {
	le := binary.LittleEndian
	b := make([]byte, 0x3000)
	copy(b, "\x7fELF\x02\x01\x01")
	le.PutUint16(b[16:], 3)
	le.PutUint16(b[18:], 62)
	le.PutUint64(b[32:], 64)
	le.PutUint16(b[54:], 56)
	le.PutUint16(b[56:], 3)
	ph := func(i int, typ, flags uint32, off, sz uint64) {
		p := b[64+56*i:]
		le.PutUint32(p, typ)
		le.PutUint32(p[4:], flags)
		le.PutUint64(p[8:], off)
		le.PutUint64(p[16:], off)
		le.PutUint64(p[32:], sz)
		le.PutUint64(p[40:], sz)
	}
	ph(0, 1, 4, 0, 0x2000)
	ph(1, 1, 5, 0x2000, 0x1000)
	ph(2, 2, 6, 0x200, 0x60)

	// Symbols 1..4 at 0x400, names at 0x500.
	vals := []uint64{modTextOff, modTextOff + modTextLen, modRodataOff, modRodataOff + modRodataLen}
	name := uint32(1)
	for i, s := range modSyms {
		e := b[0x400+24*(i+1):]
		le.PutUint32(e, name)
		e[4] = 0x10 // global, notype
		le.PutUint16(e[6:], 1)
		le.PutUint64(e[8:], vals[i])
		copy(b[0x500+name:], s)
		name += uint32(len(s)) + 1
	}
	dyn := func(i int, tag, val uint64) {
		le.PutUint64(b[0x200+16*i:], tag)
		le.PutUint64(b[0x200+16*i+8:], val)
	}
	dyn(0, 5, 0x500) // DT_STRTAB
	dyn(1, 6, 0x400) // DT_SYMTAB
	if gnu {
		dyn(2, 0x6ffffef5, 0x300)
		// One bucket, symbols 1..4 hashed, one bloom word (not consulted).
		le.PutUint32(b[0x300:], 1)
		le.PutUint32(b[0x304:], 1)
		le.PutUint32(b[0x308:], 1)
		le.PutUint64(b[0x310:], ^uint64(0))
		le.PutUint32(b[0x318:], 1) // bucket 0: symbol 1
		for i, s := range modSyms {
			h := uint32(5381)
			for j := 0; j < len(s); j++ {
				h = h*33 + uint32(s[j])
			}
			h &^= 1
			if i == len(modSyms)-1 {
				h |= 1
			}
			le.PutUint32(b[0x31c+4*i:], h)
		}
	} else {
		dyn(2, 4, 0x300)
		// One bucket holding the chain 1 -> 2 -> 3 -> 4.
		le.PutUint32(b[0x300:], 1)
		le.PutUint32(b[0x304:], 5)
		le.PutUint32(b[0x308:], 1)
		for i := 1; i < 4; i++ {
			le.PutUint32(b[0x30c+4*i:], uint32(i+1))
		}
	}
	// (the fourth dynamic entry, DT_NULL, is zero)

	for i := modRodataOff; i < modRodataOff+modRodataLen; i++ {
		b[i] = byte(i)
	}
	for i := modTextOff; i < modTextOff+modTextLen; i++ {
		b[i] = byte(i * 7)
	}
	sum := ModuleHMAC(b[modTextOff:modTextOff+modTextLen], b[modRodataOff:modRodataOff+modRodataLen])
	for _, at := range hashAt {
		copy(b[at:], sum[:])
	}
	return b
}

func TestSelfHashOf(t *testing.T) {
	for _, gnu := range []bool{false, true} {
		kind := map[bool]string{false: "DT_HASH", true: "DT_GNU_HASH"}[gnu]
		b := moduleELF(gnu, 0xa00)
		sh := SelfHashOf(bytes.NewReader(b), int64(len(b)))
		if sh == nil {
			t.Fatalf("%s: no module found", kind)
		}
		if sh.TextOff != modTextOff || sh.TextLen != modTextLen || sh.RodataOff != modRodataOff || sh.RodataLen != modRodataLen || sh.HashOff != 0xa00 {
			t.Errorf("%s: module %+v", kind, sh)
		}
		if !bytes.Equal(sh.Rodata, b[modRodataOff:modRodataOff+modRodataLen]) {
			t.Errorf("%s: wrong rodata", kind)
		}
		if !bytes.Equal(sh.Sum[:], b[0xa00:0xa20]) {
			t.Errorf("%s: wrong sum %x", kind, sh.Sum)
		}

		// No HMAC in the file: not a module we can fix up (counted).
		before := RefusalCount(selfNoMatch)
		b = moduleELF(gnu)
		if sh := SelfHashOf(bytes.NewReader(b), int64(len(b))); sh != nil {
			t.Errorf("%s: found %+v without the HMAC in the file", kind, sh)
		}
		if RefusalCount(selfNoMatch) != before+1 {
			t.Errorf("%s: the refusal was not counted", kind)
		}

		// Two copies of it: no unique place.
		before = RefusalCount(selfManyMatch)
		b = moduleELF(gnu, 0xa00, 0xb00)
		if sh := SelfHashOf(bytes.NewReader(b), int64(len(b))); sh != nil {
			t.Errorf("%s: found %+v with two copies of the HMAC", kind, sh)
		}
		if RefusalCount(selfManyMatch) != before+1 {
			t.Errorf("%s: the refusal was not counted", kind)
		}

		// The HMAC in the executable segment is no place to write.
		b = moduleELF(gnu)
		copy(b[0x2f00:], moduleHMACOf(b))
		if sh := SelfHashOf(bytes.NewReader(b), int64(len(b))); sh != nil {
			t.Errorf("%s: found %+v with the HMAC in code", kind, sh)
		}
	}
}

// moduleHMACOf returns the HMAC of the module of the file made by moduleELF.
func moduleHMACOf(b []byte) []byte {
	sum := ModuleHMAC(b[modTextOff:modTextOff+modTextLen], b[modRodataOff:modRodataOff+modRodataLen])
	return sum[:]
}

// Files that are not a module cost nothing and are not counted.
func TestSelfHashOfOtherFiles(t *testing.T) {
	b := testELF(true, 0)
	if sh := SelfHashOf(bytes.NewReader(b), int64(len(b))); sh != nil {
		t.Errorf("found %+v in a file without the symbols", sh)
	}
	for _, b := range [][]byte{nil, []byte("not an ELF file"), moduleELF(false)[:0x300]} {
		if sh := SelfHashOf(bytes.NewReader(b), int64(len(b))); sh != nil {
			t.Errorf("found %+v in %d bytes", sh, len(b))
		}
	}
}
