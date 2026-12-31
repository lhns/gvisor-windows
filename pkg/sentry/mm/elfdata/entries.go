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
	"slices"
)

const (
	maxEntries  = 1 << 20
	maxSymBytes = 16 << 20
	shtSymtab   = 2
	shtDynsym   = 11
	symentSize  = 24
	sttFunc     = 2
	symTypeMask = 0x0f
)

// Entries returns the sorted file offsets where code is known to start: the first
// byte of every FDE (from PT_GNU_EH_FRAME's table) and of every function symbol
// (STT_FUNC in .symtab and .dynsym) inside an executable section; fdes reports
// whether the FDE table was read; noSections whether the file has no usable
// section headers. The platform takes the bytes right after an unconditional
// jump that no branch and no entry reaches for data, not code (ADR 0086
// amendment). Whatever cannot be read is left out (fewer entries, never wrong ones).
func Entries(r io.ReaderAt, size int64) (starts []uint64, fdes, noSections bool) {
	f := &file{r: r, size: uint64(size)}
	if !f.readHeaders() {
		return nil, false, true
	}
	_, state := f.shdrs()
	noSections = state != shOK
	starts, fdes = f.fdeStarts()
	if _, code, ok := f.fromSections(); ok {
		starts = append(starts, f.funcSymbols(merge(code))...)
	}
	slices.Sort(starts)
	starts = slices.Compact(starts)
	if len(starts) > maxEntries {
		starts = starts[:maxEntries]
	}
	return starts, fdes, noSections
}

// fdeStarts returns the file offsets of the code of the FDEs listed in the
// .eh_frame_hdr segment's binary search table.
func (f *file) fdeStarts() ([]uint64, bool) {
	var hdr *seg
	for i := range f.segs {
		if f.segs[i].typ == ptEHFrame {
			hdr = &f.segs[i]
			break
		}
	}
	if hdr == nil || hdr.filesz < 12 {
		return nil, false
	}
	le := binary.LittleEndian
	h := f.read(hdr.off, 4)
	if h == nil || h[0] != 1 || h[2] != peUdata4 || h[3] != peDatarelSdata4 || h[1] == 0xff {
		return nil, false
	}
	ptrLen := encSize(h[1] & 0x0f)
	if ptrLen != 4 && ptrLen != 8 || hdr.filesz < 8+ptrLen {
		return nil, false
	}
	cb := f.read(hdr.off+4+ptrLen, 4)
	if cb == nil {
		return nil, false
	}
	count := uint64(le.Uint32(cb))
	if count == 0 || count > maxFDEs || hdr.filesz < 8+ptrLen+count*8 {
		return nil, false
	}
	table := f.read(hdr.off+8+ptrLen, count*8)
	if table == nil {
		return nil, false
	}
	out := make([]uint64, 0, count)
	for i := uint64(0); i < count; i++ {
		begin := int64(hdr.vaddr) + int64(int32(le.Uint32(table[i*8:])))
		if begin < 0 {
			continue
		}
		if o, ok := f.offsetOf(uint64(begin)); ok {
			out = append(out, o)
		}
	}
	return out, true
}

// funcSymbols returns the file offsets of the function symbols of .symtab and
// .dynsym that lie in code (sorted ranges), reading at most maxSymBytes.
func (f *file) funcSymbols(code []Range) []uint64 {
	sh, state := f.shdrs()
	if state != shOK {
		return nil
	}
	le := binary.LittleEndian
	var out []uint64
	read := uint64(0)
	for i := uint64(1); i < uint64(len(sh)/shentSize); i++ {
		s := sh[i*shentSize:]
		typ, off, sz := le.Uint32(s[4:]), le.Uint64(s[24:]), le.Uint64(s[32:])
		if typ != shtSymtab && typ != shtDynsym || sz < symentSize {
			continue
		}
		sz -= sz % symentSize
		if read += sz; read > maxSymBytes {
			break
		}
		b := f.read(off, sz)
		if b == nil {
			continue
		}
		for j := uint64(0); j+symentSize <= sz; j += symentSize {
			e := b[j:]
			if e[4]&symTypeMask != sttFunc {
				continue
			}
			v := le.Uint64(e[8:])
			if v == 0 {
				continue
			}
			if o, ok := f.offsetOf(v); ok && inRanges(code, o) {
				out = append(out, o)
			}
		}
	}
	return out
}
