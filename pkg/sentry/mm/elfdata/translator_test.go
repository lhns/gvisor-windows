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

// note builds one ELF note; name includes its NUL, which namesz counts.
func note(name string, desc []byte, typ uint32) []byte {
	le := binary.LittleEndian
	pad := func(b []byte) []byte {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		return b
	}
	b := le.AppendUint32(nil, uint32(len(name)))
	b = le.AppendUint32(b, uint32(len(desc)))
	b = le.AppendUint32(b, typ)
	b = append(b, pad([]byte(name))...)
	return append(b, pad(append([]byte(nil), desc...))...)
}

// elfWith builds an ELF header with a PT_LOAD and a PT_NOTE holding notes.
func elfWith(notes []byte) []byte {
	le := binary.LittleEndian
	const phnum = 2
	b := make([]byte, ehdrSize+phnum*phentSize)
	copy(b, "\x7fELF")
	b[4], b[5] = 2, 1
	le.PutUint64(b[32:], ehdrSize)
	le.PutUint16(b[54:], phentSize)
	le.PutUint16(b[56:], phnum)
	ph := b[ehdrSize:]
	le.PutUint32(ph, ptLoad)
	le.PutUint32(ph[phentSize:], ptNote)
	off := uint64(len(b))
	le.PutUint64(ph[phentSize+8:], off)
	le.PutUint64(ph[phentSize+32:], uint64(len(notes)))
	return append(b, notes...)
}

func TestHasTranslatorNote(t *testing.T) {
	ours := note("gVisor\x00", nil, NTGVisorTranslator)
	build := note("GNU\x00", bytes.Repeat([]byte{1}, 20), 3)
	for _, tc := range []struct {
		name string
		elf  []byte
		want bool
	}{
		{"alone", elfWith(ours), true},
		{"after another note", elfWith(append(append([]byte(nil), build...), ours...)), true},
		{"before another note", elfWith(append(append([]byte(nil), ours...), build...)), true},
		{"no notes", elfWith(nil), false},
		{"only build-id", elfWith(build), false},
		{"other type", elfWith(note("gVisor\x00", nil, 2)), false},
		{"other name", elfWith(note("gVisoR\x00", nil, NTGVisorTranslator)), false},
		{"has a descriptor", elfWith(note("gVisor\x00", []byte{1, 2, 3, 4}, NTGVisorTranslator)), false},
		{"truncated note", elfWith(ours[:len(ours)-2]), false},
		{"truncated segment", elfWith(ours)[:ehdrSize+2*phentSize+6], false},
		{"not ELF", []byte("hello"), false},
	} {
		if got := HasTranslatorNote(bytes.NewReader(tc.elf), int64(len(tc.elf))); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
