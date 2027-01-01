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

// testELF builds an x86-64 ELF file: one R E segment over [0,0x1000) at 0x400000
// with .dynstr at 0x100, .text at 0x200 and .rodata at 0x300; with sections, their
// headers at 0x1000, without, a RW segment at 0x1000 holding the dynamic table
// (DT_STRTAB, DT_STRSZ).
func testELF(sections bool, entry uint64) []byte {
	le := binary.LittleEndian
	b := make([]byte, 0x1100)
	copy(b, "\x7fELF\x02\x01\x01")
	le.PutUint16(b[16:], 3)
	le.PutUint16(b[18:], 62)
	le.PutUint64(b[24:], entry)
	le.PutUint64(b[32:], 64)
	le.PutUint16(b[54:], 56)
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
	copy(b[0x100:], "fread\x00strcmp\x00")
	if sections {
		le.PutUint16(b[56:], 1)
		le.PutUint64(b[40:], 0x1000)
		le.PutUint16(b[58:], 64)
		le.PutUint16(b[60:], 4)
		sh := func(i int, typ uint32, flags, off, sz uint64) {
			s := b[0x1000+64*i:]
			le.PutUint32(s[4:], typ)
			le.PutUint64(s[8:], flags)
			le.PutUint64(s[16:], 0x400000+off)
			le.PutUint64(s[24:], off)
			le.PutUint64(s[32:], sz)
		}
		sh(1, 3, 2, 0x100, 0x40)  // .dynstr
		sh(2, 1, 6, 0x200, 0x100) // .text
		sh(3, 1, 2, 0x300, 0x80)  // .rodata
		return b
	}
	le.PutUint16(b[56:], 3)
	ph(1, 1, 6, 0x1000, 0x601000, 0x100)
	ph(2, 2, 6, 0x1000, 0x601000, 0x30)
	d := b[0x1000:]
	le.PutUint64(d, 5) // DT_STRTAB
	le.PutUint64(d[8:], 0x400100)
	le.PutUint64(d[16:], 10) // DT_STRSZ
	le.PutUint64(d[24:], 0x40)
	return b
}

// TestRanges: the data of an executable segment come from the section headers and,
// without them, from the dynamic table; ranges over the entry point are refused.
func TestRanges(t *testing.T) {
	rs := func(b []byte) []Range { return ranges(bytes.NewReader(b), int64(len(b))) }
	// With sections, every byte outside .text, up to the end of the file
	// (headers, tables, gaps, the section header table).
	if got, want := rs(testELF(true, 0x400200)), []Range{{Start: 0, End: 0x200}, {Start: 0x300, End: 0x1100}}; !reflect.DeepEqual(got, want) {
		t.Errorf("with sections: %v, want %v", got, want)
	}
	// An entry point outside the executable sections: only the allocated data sections.
	if got, want := rs(testELF(true, 0x400380)), []Range{{Start: 0, End: 120}, {Start: 0x100, End: 0x140}, {Start: 0x300, End: 0x380}}; !reflect.DeepEqual(got, want) {
		t.Errorf("with sections, entry outside .text: %v, want %v", got, want)
	}
	if got, want := rs(testELF(false, 0x400200)), []Range{{Start: 0, End: 64 + 3*56}, {Start: 0x100, End: 0x140}}; !reflect.DeepEqual(got, want) {
		t.Errorf("without sections: %v, want %v", got, want)
	}
	if got := rs(testELF(false, 0x400104)); got != nil {
		t.Errorf("entry point in .dynstr: %v, want nil", got)
	}
	if got, want := rs(testELF(true, 0x400200)[:0x1080]), []Range{{Start: 0, End: 120}}; !reflect.DeepEqual(got, want) {
		t.Errorf("section headers cut off (the headers only): %v, want %v", got, want)
	}
}
