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

// gvisor-windows: the zero padding before function starts, from the symbols of
// .gnu_debugdata (ADR 0089). Follows Android's mini debug info (AOSP, "Minimal debug
// info": .gnu_debugdata is an xz-compressed ELF file whose .symtab lists the
// functions; the GDB "MiniDebugInfo" convention) and the ELF gABI symbol table
// (Elf64_Sym).
//
// A linear decode of x86-64 text is out of step after zero padding of odd length
// before an aligned function: the fill reads as `00 00 ... 00 65 48` (add %ah,0x48(%rbp)),
// which swallows the 0x65 of a first instruction `mov %gs:0xd8,%rax`, and the
// platform misses the %gs load (ART's nterp handlers in libart). The sized function
// symbols are exact function extents, so the zero bytes between the end of one and
// the start of the next are padding, never code.

import (
	"bytes"
	"encoding/binary"
	"io"
	"slices"
	"time"

	"github.com/ulikunitz/xz"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

const (
	dbgSymtab = 2
	dbgSymEnt = 24
	dbgFunc   = 2
	dbgShnLo  = 0xff00 // SHN_LORESERVE: ABS, COMMON, ...

	debugSection = ".gnu_debugdata"

	// debugMaxInflate caps the decompressed size. The inner file holds only the
	// symbol table and its strings (the sections are NOBITS): the biggest of the
	// x86-64 redroid 15 files, libart, has well under 4 MiB, so 32 MiB is a wide
	// margin that still bounds what a guest file can make the Sentry allocate.
	debugMaxInflate = 32 << 20
	// The compressed section and the decoder's dictionary (allocated whole from
	// the size the stream declares) are capped too.
	debugMaxPacked = 8 << 20
	debugMaxDict   = 32 << 20
	// debugMaxReadBytes bounds the text read to look at the bytes before the
	// function starts, in 64 KiB blocks.
	debugMaxReadBytes = 64 << 20
)

// DebugGaps returns the sorted, disjoint file ranges of the x86-64 ELF file r (of
// size bytes) that are zero padding before a function: for each sized FUNC symbol
// of its .gnu_debugdata that lies in an executable section, the run of 0x00 bytes
// just before its start and after the end of the previous symbol. A function that
// is padded with int3 or nops gives no range. It returns nil for a file without
// .gnu_debugdata and for one that does not check out (an xz error, a decompressed
// size over the cap, a malformed inner ELF file, a symbol that is not inside the
// PT_LOAD segments or overlaps another): the file is then scanned as before. The
// result is counted ("elfdata: debugdata parsed", "elfdata: debugdata rejected,
// <reason>", "elfdata: debugdata gap ranges", RefusalCount).
func DebugGaps(r io.ReaderAt, size int64) []Range {
	f := &file{r: r, size: uint64(size)}
	if !f.readHeaders() {
		return nil
	}
	var t0 time.Time
	if profkeys.On {
		t0 = time.Now()
	}
	gaps, why := f.debugGaps()
	if why != "" {
		why = "debugdata rejected, " + why
		count(why)
		if profkeys.On {
			profkeys.Add("elfdata: "+why, 1, int64(time.Since(t0)))
		}
		return nil
	}
	count("debugdata parsed")
	if profkeys.On {
		profkeys.Add("elfdata: debugdata parsed", 1, int64(time.Since(t0)))
		profkeys.Add("elfdata: debugdata gap ranges", int64(len(gaps)), 0)
	}
	return gaps
}

// debugSym is a function extent in the outer file, with the start of the
// executable section it is in.
type debugSym struct {
	Range
	sec uint64
}

// debugGaps returns the gaps, or the reason for refusing the file.
func (f *file) debugGaps() ([]Range, string) {
	le := binary.LittleEndian
	sh, state := f.shdrs()
	if state != shOK {
		return nil, "no section"
	}
	shnum := uint64(len(sh) / shentSize)
	if n := uint64(le.Uint16(f.ehdr[62:])); n == 0 || n >= shnum {
		return nil, "no section"
	}
	names := f.sectionData(sh[uint64(le.Uint16(f.ehdr[62:]))*shentSize:], 1<<20)
	var packed []byte
	var execs []Range
	for i := uint64(1); i < shnum; i++ {
		s := sh[i*shentSize:]
		typ, flags, addr, off, sz := le.Uint32(s[4:]), le.Uint64(s[8:]), le.Uint64(s[16:]), le.Uint64(s[24:]), le.Uint64(s[32:])
		if flags&shfExec != 0 && typ != shtNobits && flags&shfAlloc != 0 && sz != 0 {
			if o, ok := f.offsetOf(addr); ok && o == off && off+sz > off && off+sz <= f.size {
				execs = append(execs, Range{off, off + sz})
			}
		}
		if n := uint64(le.Uint32(s)); n < uint64(len(names)) {
			if nm, _, _ := bytes.Cut(names[n:], []byte{0}); string(nm) == debugSection {
				if packed != nil || typ == shtNobits || sz == 0 {
					return nil, "section"
				}
				if packed = f.sectionData(s, debugMaxPacked); packed == nil {
					return nil, "section"
				}
			}
		}
	}
	if packed == nil {
		return nil, "no section"
	}
	execs = merge(execs)

	zr, err := xz.ReaderConfig{DictCap: debugMaxDict}.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, "xz"
	}
	inner, err := io.ReadAll(io.LimitReader(zr, debugMaxInflate+1))
	switch {
	case err != nil:
		return nil, "xz"
	case len(inner) > debugMaxInflate:
		return nil, "size cap"
	}
	syms, why := f.debugSyms(inner, execs)
	if why != "" {
		return nil, why
	}

	slices.SortFunc(syms, func(a, b debugSym) int {
		if a.Start != b.Start {
			return int(min(max(int64(a.Start)-int64(b.Start), -1), 1))
		}
		return int(min(max(int64(a.End)-int64(b.End), -1), 1))
	})
	syms = slices.Compact(syms) // aliases: the same extent under several names
	c := &chunks{f: f, m: map[uint64][]byte{}, limit: debugMaxReadBytes}
	var gaps []Range
	prevEnd := uint64(0)
	for _, s := range syms {
		if s.Start < prevEnd {
			return nil, "overlapping symbols"
		}
		lo := max(prevEnd, s.sec)
		at := s.Start
		for at > lo {
			b := c.view(at-1, 1)
			if b == nil {
				return nil, "read cap"
			}
			if b[0] != 0 {
				break
			}
			at--
		}
		if at < s.Start {
			gaps = append(gaps, Range{at, s.Start})
		}
		prevEnd = s.End
	}
	return gaps, ""
}

// sectionData reads the section whose header is s, or returns nil if it is over max
// bytes, not in the file or not readable.
func (f *file) sectionData(s []byte, limit uint64) []byte {
	le := binary.LittleEndian
	off, sz := le.Uint64(s[24:]), le.Uint64(s[32:])
	if sz > limit {
		return nil
	}
	return f.read(off, sz)
}

// debugSyms returns the sized FUNC symbols of the .symtab of the inner ELF file b
// that lie in the executable sections execs of the outer file, as file ranges.
func (f *file) debugSyms(b []byte, execs []Range) ([]debugSym, string) {
	le := binary.LittleEndian
	if len(b) < ehdrSize || string(b[:4]) != "\x7fELF" || b[4] != 2 || b[5] != 1 || le.Uint16(b[18:]) != 62 {
		return nil, "inner ELF"
	}
	shoff, shnum := le.Uint64(b[40:]), uint64(le.Uint16(b[60:]))
	if le.Uint16(b[58:]) != shentSize || shnum == 0 || shnum > maxShnum || shoff > uint64(len(b)) ||
		shnum*shentSize > uint64(len(b))-shoff {
		return nil, "inner ELF"
	}
	var tab []byte
	for i := uint64(0); i < shnum; i++ {
		s := b[shoff+i*shentSize:]
		if le.Uint32(s[4:]) != dbgSymtab {
			continue
		}
		off, sz := le.Uint64(s[24:]), le.Uint64(s[32:])
		if tab != nil || le.Uint64(s[56:]) != dbgSymEnt || sz%dbgSymEnt != 0 || off > uint64(len(b)) || sz > uint64(len(b))-off {
			return nil, "inner symtab"
		}
		tab = b[off : off+sz]
	}
	if tab == nil {
		return nil, "inner symtab"
	}
	var syms []debugSym
	for ; len(tab) >= dbgSymEnt; tab = tab[dbgSymEnt:] {
		info, shndx, value, size := tab[4], le.Uint16(tab[6:]), le.Uint64(tab[8:]), le.Uint64(tab[16:])
		if info&15 != dbgFunc || size == 0 || shndx == 0 || shndx >= dbgShnLo {
			continue
		}
		start, ok := f.offsetOf(value)
		if !ok || value+size < value {
			return nil, "symbol outside PT_LOAD"
		}
		// The whole function is in one segment.
		if end, ok := f.offsetOf(value + size - 1); !ok || end-start != size-1 {
			return nil, "symbol outside PT_LOAD"
		}
		for _, x := range execs {
			if start >= x.Start && start+size <= x.End {
				syms = append(syms, debugSym{Range{start, start + size}, x.Start})
				break
			}
		}
	}
	return syms, ""
}
