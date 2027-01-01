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

// ProbeSection is an allocated section of a file (probe only: where a %gs site lies).
type ProbeSection struct {
	Name      string
	Off, Size uint64
	Exec      bool
}

// ProbeSections lists the allocated sections of the x86-64 ELF file r, or nil.
func ProbeSections(r io.ReaderAt, size int64) []ProbeSection {
	f := &file{r: r, size: uint64(size)}
	if !f.readHeaders() {
		return nil
	}
	sh, st := f.shdrs()
	if st != shOK {
		return nil
	}
	le := binary.LittleEndian
	n := len(sh) / shentSize
	stri := int(le.Uint16(f.ehdr[62:]))
	var strtab []byte
	if stri < n {
		s := sh[stri*shentSize:]
		if sz := le.Uint64(s[32:]); sz < 1<<20 {
			strtab = f.read(le.Uint64(s[24:]), sz)
		}
	}
	var out []ProbeSection
	for i := 0; i < n; i++ {
		s := sh[i*shentSize:]
		typ, flags, off, sz := le.Uint32(s[4:]), le.Uint64(s[8:]), le.Uint64(s[24:]), le.Uint64(s[32:])
		if flags&2 == 0 || typ == 8 || sz == 0 { // SHF_ALLOC, not SHT_NOBITS
			continue
		}
		name := "?"
		if no := int(le.Uint32(s)); no < len(strtab) {
			e := no
			for e < len(strtab) && strtab[e] != 0 {
				e++
			}
			name = string(strtab[no:e])
		}
		out = append(out, ProbeSection{Name: name, Off: off, Size: sz, Exec: flags&4 != 0})
	}
	return out
}
