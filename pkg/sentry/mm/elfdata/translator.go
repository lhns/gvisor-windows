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
	"encoding/binary"
	"io"
)

// The translator note (gvisor-windows, ADR 0049): a PT_NOTE entry named "gVisor"
// with type NTGVisorTranslator and no descriptor marks an executable that runs
// its application from a code cache (DynamoRIO's libdynamorio.so).
const (
	NTGVisorTranslator = 1
	translatorName     = "gVisor\x00"
	maxNoteSegment     = 64 << 10
)

// HasTranslatorNote reports whether the x86-64 ELF file r (of size bytes) has the
// translator note in a PT_NOTE segment. Any malformed input gives false.
func HasTranslatorNote(r io.ReaderAt, size int64) bool {
	f := &file{r: r, size: uint64(size)}
	h := f.read(0, ehdrSize)
	if h == nil || string(h[:4]) != "\x7fELF" || h[4] != 2 || h[5] != 1 {
		return false
	}
	le := binary.LittleEndian
	phoff, phnum := le.Uint64(h[32:]), uint64(le.Uint16(h[56:]))
	if le.Uint16(h[54:]) != phentSize || phnum == 0 || phnum > maxPhnum {
		return false
	}
	ph := f.read(phoff, phnum*phentSize)
	if ph == nil {
		return false
	}
	for i := uint64(0); i < phnum; i++ {
		p := ph[i*phentSize:]
		if le.Uint32(p) != ptNote {
			continue
		}
		off, filesz := le.Uint64(p[8:]), le.Uint64(p[32:])
		if filesz > maxNoteSegment {
			continue
		}
		if hasTranslatorNote(f.read(off, filesz)) {
			return true
		}
	}
	return false
}

func hasTranslatorNote(b []byte) bool {
	le := binary.LittleEndian
	for len(b) >= 12 {
		namesz, descsz, typ := uint64(le.Uint32(b)), uint64(le.Uint32(b[4:])), le.Uint32(b[8:])
		nameEnd := 12 + (namesz+3)&^3
		next := nameEnd + (descsz+3)&^3
		if next > uint64(len(b)) {
			return false
		}
		if typ == NTGVisorTranslator && descsz == 0 && namesz == uint64(len(translatorName)) &&
			string(b[12:12+namesz]) == translatorName {
			return true
		}
		b = b[next:]
	}
	return false
}
