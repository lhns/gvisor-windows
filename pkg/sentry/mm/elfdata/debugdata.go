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
// just before its start and after the end of all the symbols before it. A function that
// is padded with int3 or nops gives no range. It returns nil for a file without
// .gnu_debugdata and for one that does not check out (an xz error, a decompressed
// size over the cap, a malformed inner ELF file, a symbol that is not inside the
// PT_LOAD segments): the file is then scanned as before. The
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
	if why == whySkipped {
		why = "debugdata skipped, no candidate"
		count(why)
		if profkeys.On {
			profkeys.Add("elfdata: "+why, 1, int64(time.Since(t0)))
		}
		return nil
	}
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

// whySkipped is debugGaps' reason for a file the pre-filter clears: not a rejection.
const whySkipped = "skipped"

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
	var dd []byte // the header of .gnu_debugdata
	var execs []Range
	var vas []uint64 // the virtual address of each of execs
	for i := uint64(1); i < shnum; i++ {
		s := sh[i*shentSize:]
		typ, flags, addr, off, sz := le.Uint32(s[4:]), le.Uint64(s[8:]), le.Uint64(s[16:]), le.Uint64(s[24:]), le.Uint64(s[32:])
		if flags&shfExec != 0 && typ != shtNobits && flags&shfAlloc != 0 && sz != 0 {
			if o, ok := f.offsetOf(addr); ok && o == off && off+sz > off && off+sz <= f.size {
				execs = append(execs, Range{off, off + sz})
				vas = append(vas, addr)
			}
		}
		if n := uint64(le.Uint32(s)); n < uint64(len(names)) {
			if nm, _, _ := bytes.Cut(names[n:], []byte{0}); string(nm) == debugSection {
				if dd != nil || typ == shtNobits || sz == 0 {
					return nil, "section"
				}
				dd = s
			}
		}
	}
	if dd == nil {
		return nil, "no section"
	}
	// Pre-filter (see hasSwallowCandidate): a file without a candidate entry in its
	// code cannot have the swallow, so the section is neither read nor decompressed.
	if !f.hasSwallowCandidate(execs, vas) {
		return nil, whySkipped
	}
	c := &chunks{f: f, m: map[uint64][]byte{}, limit: debugMaxReadBytes}
	packed := f.sectionData(dd, debugMaxPacked)
	if packed == nil {
		return nil, "section"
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
	var gaps []Range
	// Symbols may overlap: clang's CFI jump tables (".cfi_jt") give each 8-byte
	// entry the size of the rest of the table, and a local label or a .cold part can
	// sit inside a function (probe over the redroid image: 123 of 1,477 files, all
	// of these shapes). A gap is taken only after the maximum end of all earlier
	// symbols, so an overlap never makes a gap cover code; it only shortens or drops
	// it.
	prevEnd := uint64(0)
	for _, s := range syms {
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
		prevEnd = max(prevEnd, s.End)
	}
	return gaps, ""
}

// swallowLookback is how far before a block the pre-filter reads: the longest zero
// fill it accepts (127) and the longest transfer it looks for (5 bytes), rounded up.
const swallowLookback = 160

// swallowBlock is the pre-filter's read size. One large read is much cheaper than
// many 64 KiB ones through the file (a variable so tests can use small blocks).
var swallowBlock uint64 = 1 << 20

// hasSwallowCandidate reports whether a function entry could be a swallow victim: a
// 0x65 byte at a 16-aligned virtual address in one of the executable sections execs
// (vas are their addresses) that follows an odd number (1..127) of 0x00 bytes, which
// follow the end of an unconditional transfer (see endsTransfer). The text is
// streamed through one buffer: nothing is kept. It is true when it cannot tell (a
// read error or over the cap, or a candidate near a section start, where the bytes
// before it are in another section).
//
// This only decides whether to decompress the symbols. The swallow is `00 65`
// consumed as one instruction: it needs an odd zero fill, entered only after code
// that does not fall through, right before a 16-aligned entry. Any form that
// matches counts, so a false match costs time, never correctness.
//
// It runs at MMap time, before mm's locks are taken, and must stay there: reading
// the file takes filesystem locks that are ranked above mm's (ADR 0089). So it is
// kept cheap instead: big reads, and bytes.Index (SIMD) for the "00 65" pair that
// every candidate contains, with the full rule applied only at those hits.
func (f *file) hasSwallowCandidate(execs []Range, vas []uint64) bool {
	var buf []byte
	var total uint64
	var readNs, checkNs time.Duration
	if profkeys.On {
		defer func() {
			profkeys.Add("elfdata: debugdata prefilter, read", 1, int64(readNs))
			profkeys.Add("elfdata: debugdata prefilter, check", 1, int64(checkNs))
			profkeys.Add("elfdata: debugdata prefilter, bytes read", 1, int64(total))
		}()
	}
	var zeroSixtyFive = []byte{0x00, 0x65}
	for i, x := range execs {
		// A small section does not read a whole block.
		if need := swallowLookback + min(swallowBlock, x.End-x.Start); uint64(len(buf)) < need {
			buf = make([]byte, need)
		}
		for s := x.Start; s < x.End; s += swallowBlock {
			e := min(x.End, s+swallowBlock)
			ws := s - min(s-x.Start, swallowLookback)
			if total += e - ws; total > debugMaxReadBytes {
				return true
			}
			b := buf[:e-ws]
			var t0 time.Time
			if profkeys.On {
				t0 = time.Now()
			}
			n, _ := f.r.ReadAt(b, int64(ws))
			if profkeys.On {
				readNs += time.Since(t0)
				t0 = time.Now()
			}
			if n != len(b) {
				return true
			}
			found := f.swallowHit(b, ws, s, x.Start, vas[i], zeroSixtyFive)
			if profkeys.On {
				checkNs += time.Since(t0)
			}
			if found {
				return true
			}
		}
	}
	return false
}

// swallowHit applies the pre-filter rule to the entries at [s, s+len(b)-(s-ws)) of
// the section that starts at xs (virtual address va), where b holds the file bytes
// from ws. pair is {0x00, 0x65}.
func (f *file) swallowHit(b []byte, ws, s, xs, va uint64, pair []byte) bool {
	aligned := func(o uint64) bool { return (va+(o-xs))&15 == 0 }
	from := s - ws // index in b of the first entry
	// A 0x65 at the section start has nothing before it: the fill would begin in
	// another section, so the pre-filter cannot tell.
	if s == xs && b[0] == 0x65 && aligned(s) {
		return true
	}
	// A hit's 0x00 may be the byte before the first entry, so search from there.
	for q := max(from, 1) - 1; q < uint64(len(b)); {
		i := bytes.Index(b[q:], pair)
		if i < 0 {
			return false
		}
		p := q + uint64(i) + 1 // index of the 0x65
		o := ws + p
		if aligned(o) && zeroFillAfterTransfer(b[:p], ws == xs) {
			return true
		}
		q = p // the 0x65 cannot start a pair, the next one starts after it
	}
	return false
}

// zeroFillAfterTransfer reports whether pre, the bytes before an entry, ends in an
// odd number (1..127) of zeros preceded by the end of an unconditional transfer.
// atStart is true if pre begins at a section start: it is then true if the fill or
// the transfer would begin before it.
func zeroFillAfterTransfer(pre []byte, atStart bool) bool {
	n := len(pre)
	for k := 1; k <= 127; k++ {
		if k > n {
			return atStart
		}
		if pre[n-k] != 0 {
			return false
		}
		if k&1 == 0 {
			continue
		}
		q := pre[:n-k]
		if endsTransfer(q) || (atStart && len(q) < 5) {
			return true
		}
	}
	return false
}

// endsTransfer reports whether q ends in an instruction after which execution does
// not continue: ret (c3), int3 (cc), ud2 (0f 0b), jmp rel8 (eb xx), jmp rel32
// (e9 xx xx xx xx) or jmp *%reg (ff e0..e7).
func endsTransfer(q []byte) bool {
	l := len(q)
	return l >= 1 && (q[l-1] == 0xc3 || q[l-1] == 0xcc) ||
		l >= 2 && (q[l-2] == 0xeb || q[l-2] == 0xff && q[l-1]&0xf8 == 0xe0 || q[l-2] == 0x0f && q[l-1] == 0x0b) ||
		l >= 5 && q[l-5] == 0xe9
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
