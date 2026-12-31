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

// TestEntries: the FDE starts and the function symbols inside executable sections
// are entries; other symbols and FDE-less files give fewer, never wrong ones.
func TestEntries(t *testing.T) {
	le := binary.LittleEndian
	entries := func(b []byte) ([]uint64, bool, bool) { return Entries(bytes.NewReader(b), int64(len(b))) }
	if got, fdes, nosec := entries(ehELF(nil)); !reflect.DeepEqual(got, []uint64{0x200}) || !fdes || nosec {
		t.Errorf("one FDE: %#x fdes %v nosections %v, want [0x200] true false", got, fdes, nosec)
	}
	withSyms := func(b []byte) {
		le.PutUint16(b[60:], 6)
		sym := func(i int, info byte, va uint64) {
			e := b[0x700+24*i:]
			e[4] = info
			le.PutUint64(e[8:], va)
		}
		sym(1, 0x12, 0x400280) // global FUNC in .text
		sym(2, 0x12, 0x400400) // FUNC in .eh_frame: not code
		sym(3, 0x11, 0x400290) // OBJECT
		sym(4, 0x02, 0)        // FUNC at 0: undefined
		s := b[0x1000+64*5:]
		le.PutUint32(s[4:], 2) // SHT_SYMTAB
		le.PutUint64(s[24:], 0x700)
		le.PutUint64(s[32:], 5*24)
	}
	if got, _, _ := entries(ehELF(withSyms)); !reflect.DeepEqual(got, []uint64{0x200, 0x280}) {
		t.Errorf("with .symtab: %#x, want [0x200 0x280]", got)
	}
	noEH := func(b []byte) { le.PutUint32(b[64+56:], 0) }
	if got, fdes, _ := entries(ehELF(noEH)); got != nil || fdes {
		t.Errorf("no PT_GNU_EH_FRAME: %#x fdes %v, want none", got, fdes)
	}
	noSections := func(b []byte) { le.PutUint64(b[40:], 0); le.PutUint16(b[60:], 0) }
	if got, fdes, nosec := entries(ehELF(noSections)); !reflect.DeepEqual(got, []uint64{0x200}) || !fdes || !nosec {
		t.Errorf("no sections: %#x fdes %v nosections %v, want [0x200] true true", got, fdes, nosec)
	}
}
