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

// gvisor-windows: where the code of an ART oat file is (ADR 0086). Follows AOSP art at
// android-15.0.0_r36 (oat version 254): runtime/oat/oat.h (OatHeader),
// runtime/oat/oat_quick_method_header.h, runtime/oat/stack_map.h and
// libartbase/base/bit_memory_region.h (the CodeInfo header's varints),
// dex2oat/linker/oat_writer.cc (the layout of the code), and the trampolines of
// runtime/oat/oat.cc. Ported from the walk of tools/windows/ci/oat_probe.py, which
// closed exactly on all 36 oat files of redroid 15.0.0_64only-250627.
//
// The text of an oat file (.text, the symbol oatexec) is, for the primary boot
// oat, seven 9-byte trampolines (`jmp *%gs:disp32; int3`) at 16-byte steps
// behind 0xff padding, then a chain of methods:
//
//	[zero padding 0-12 bytes][u32 OatQuickMethodHeader][code, 16-aligned, code_size bytes]
//
// The header is the code_info_offset: the CodeInfo (in .rodata) is at code minus
// it, and its header's second varint is the code size. The next method starts at
// the 16-aligned address at or after code + code_size + 4. The padding and the
// header are not code, but a linear decode takes them for instructions that swallow
// the first instructions of the method (`03 9f 0f 00` ends in `str`), and a %gs
// load there is missed. The gaps returned here are the bytes that are not code.

import (
	"encoding/binary"
	"io"
	"time"

	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

const (
	oatISAx86_64 = 6
	oatMagic     = "oat\n"
	oatHdrSize   = 68 // magic, version, 15 u32 fields through key_value_store_size
	oatTramps    = 7
	oatTrampLen  = 9 // 65 ff 24 25 <disp32> cc
	oatTrampStep = 16

	// oatMaxReadBytes bounds what OatGaps reads of one file, in 64 KiB blocks: the
	// text in order (the method headers) and the CodeInfos (in dex order). The
	// biggest oat of redroid 15, a 12 MB service odex, is read whole; the boot
	// image's boot-framework.oat (8.8 MB, a 6.5 MB text) is the biggest that is
	// mapped by every app.
	oatMaxReadBytes = 32 << 20
)

// oatVersions are the oat versions whose layout was checked: a newer ART may change
// it, and anything else is left as code.
var oatVersions = []string{"254\x00"}

// OatGaps returns the sorted, disjoint file ranges of the ART oat file r (of size
// bytes) that are not code: the padding and the OatQuickMethodHeader before each
// method's code, and the 0xff padding between the trampolines of the primary boot
// oat. It returns nil for a file that is not an oat file, and for an oat file that
// does not check out in every detail (magic, version, ISA, executable_offset, the
// trampolines, the alignment, zero padding, each CodeInfo, the chain closing exactly
// at oatlastword+4): everything then stays code, as before. The result is counted
// ("elfdata: oat parsed", "elfdata: oat rejected, <reason>", RefusalCount).
func OatGaps(r io.ReaderAt, size int64) []Range {
	f := &file{r: r, size: uint64(size)}
	if !f.readHeaders() {
		return nil
	}
	return f.oatGaps()
}

// oatNo counts a rejection; the ns column of the key is the parse time so far.
func (f *file) oatNo(why string) []Range {
	why = "oat rejected, " + why
	count(why)
	if profkeys.On {
		profkeys.Add("elfdata: "+why, 1, f.oatElapsed())
	}
	return nil
}

// oatElapsed is the time since oatGaps found the oat symbols, in ns.
func (f *file) oatElapsed() int64 { return int64(time.Since(f.oatT0)) }

func (f *file) oatGaps() []Range {
	if profkeys.On {
		f.oatT0 = time.Now()
	}
	d, ok := f.dynInfo()
	if !ok {
		return nil
	}
	oatdata, ok := f.symbol(d, "oatdata")
	if !ok {
		return nil // not an oat file
	}
	oatexec, ok1 := f.symbol(d, "oatexec")
	last, ok2 := f.symbol(d, "oatlastword")
	dataOff, okd := f.offsetOf(oatdata)
	textOff, okt := f.offsetOf(oatexec)
	if !ok1 || !ok2 || !okd || !okt {
		return f.oatNo("symbols")
	}
	h := f.read(dataOff, oatHdrSize)
	le := binary.LittleEndian
	switch {
	case h == nil:
		return f.oatNo("read")
	case string(h[:4]) != oatMagic:
		return f.oatNo("magic")
	case !oatVersionOK(string(h[4:8])):
		return f.oatNo("version")
	case le.Uint32(h[12:]) != oatISAx86_64:
		return f.oatNo("isa")
	}
	execOff := uint64(le.Uint32(h[32:]))
	if oatexec < oatdata || execOff != oatexec-oatdata || (oatdata|oatexec)&15 != 0 {
		return f.oatNo("executable_offset")
	}
	// The text [oatexec, oatlastword+4), contiguous in the file and in an executable
	// segment; positions below are offsets from oatdata (as the oat stores them).
	textLen := last + 4 - oatexec
	if last < oatexec || textLen < 16 || !f.inExec(textOff, textLen) {
		return f.oatNo("text range")
	}
	if o, ok := f.offsetOf(last); !ok || o != textOff+textLen-4 {
		return f.oatNo("text range")
	}
	end := execOff + textLen // oat-relative end of the text
	file := func(x uint64) uint64 { return textOff + (x - execOff) }
	c := &chunks{f: f, m: map[uint64][]byte{}, limit: oatMaxReadBytes}

	var tramps [oatTramps]uint64
	for k := range tramps {
		tramps[k] = uint64(le.Uint32(h[36+4*k:]))
	}
	gaps := make([]Range, 0, 1024)
	pos := execOff
	if tramps != [oatTramps]uint64{} {
		for k, t := range tramps {
			if t != execOff+oatTrampStep*uint64(k+1) || t+oatTrampLen > end {
				return f.oatNo("trampoline")
			}
			tb, pad := c.view(file(t), oatTrampLen), c.view(file(pos), t-pos)
			if tb == nil || pad == nil {
				return f.oatNo("read cap")
			}
			if tb[0] != 0x65 || tb[1] != 0xff || tb[2] != 0x24 || tb[3] != 0x25 || tb[8] != 0xcc || !allBytes(pad, 0xff) {
				return f.oatNo("trampoline")
			}
			gaps = append(gaps, Range{file(pos), file(t)})
			pos = t + oatTrampLen
		}
	}
	for pos < end {
		code := (pos + 4 + 15) &^ 15
		if code >= end {
			return f.oatNo("closure") // bytes after the last method
		}
		hdr := code - 4
		pad, ch := c.view(file(pos), hdr-pos), c.view(file(hdr), 4)
		if pad == nil || ch == nil {
			return f.oatNo("read cap")
		}
		if !allBytes(pad, 0) {
			return f.oatNo("padding")
		}
		cio := uint64(le.Uint32(ch))
		// The CodeInfo is in .rodata, before the text.
		if cio == 0 || cio >= code || code-cio >= execOff {
			return f.oatNo("code_info_offset")
		}
		ci, ok := f.offsetOf(oatdata + code - cio)
		if !ok {
			return f.oatNo("code_info_offset")
		}
		cb := c.view(ci, 40)
		if cb == nil {
			return f.oatNo("read cap")
		}
		sz := codeInfoSize(cb)
		if sz == 0 || code+sz > end {
			return f.oatNo("code_size")
		}
		gaps = append(gaps, Range{file(pos), file(code)})
		pos = code + sz
	}
	if pos != end {
		return f.oatNo("closure")
	}
	count("oat parsed")
	if profkeys.On {
		profkeys.Add("elfdata: oat parsed", 1, f.oatElapsed())
		profkeys.Add("elfdata: oat gap ranges", int64(len(gaps)), 0)
	}
	return gaps
}

func oatVersionOK(v string) bool {
	for _, ok := range oatVersions {
		if v == ok {
			return true
		}
	}
	return false
}

// inExec reports whether [off, off+n) is inside an executable segment's file range.
func (f *file) inExec(off, n uint64) bool {
	for _, r := range f.exec {
		if off >= r.Start && off+n <= r.End && off+n >= off {
			return true
		}
	}
	return false
}

func allBytes(b []byte, v byte) bool {
	for _, x := range b {
		if x != v {
			return false
		}
	}
	return true
}

// view returns n bytes of the file at off without a copy when they lie in one
// block, else a copy; nil if they cannot be read (past the file, over the cap).
func (c *chunks) view(off, n uint64) []byte {
	if n == 0 {
		return []byte{}
	}
	if off+n < off || off+n > c.f.size {
		return nil
	}
	if base := off &^ (chunkSize - 1); off+n <= base+chunkSize {
		b := c.chunk(base)
		if b == nil || off-base+n > uint64(len(b)) {
			return nil
		}
		return b[off-base : off-base+n : off-base+n]
	}
	return c.get(off, n)
}

// codeInfoSize returns the code_size of the CodeInfo whose header starts b (at
// least 40 bytes): the header is 7 varints, a 4-bit nibble each, LSB-first, in the
// first 28 bits: a nibble up to 11 is the value, 11+n says the value follows, in
// n bytes after all nibbles, in field order. Field 0 is flags, field 1 code_size.
func codeInfoSize(b []byte) uint64 {
	nib := bits(b, 0, 28)
	pos := uint(28)
	var size uint64
	for i := uint(0); i < 2; i++ {
		x := nib >> (4 * i) & 15
		v := x
		if x > 11 {
			n := uint(x-11) * 8
			v = bits(b, pos, n)
			pos += n
		}
		size = v
	}
	return size
}

// bits returns the n (at most 32) bits at bit position pos of b, LSB-first.
func bits(b []byte, pos, n uint) uint64 {
	var v uint64
	for i := uint(0); i < (pos%8+n+7)/8; i++ {
		v |= uint64(b[pos/8+i]) << (8 * i)
	}
	return v >> (pos % 8) & (1<<n - 1)
}

// Union returns the sorted union of the sorted, disjoint range lists a and b
// (touching ranges joined).
func Union(a, b []Range) []Range {
	if len(b) == 0 {
		return a
	}
	out := make([]Range, 0, len(a)+len(b))
	for len(a) > 0 || len(b) > 0 {
		var r Range
		if len(b) == 0 || len(a) > 0 && a[0].Start <= b[0].Start {
			r, a = a[0], a[1:]
		} else {
			r, b = b[0], b[1:]
		}
		if n := len(out); n > 0 && r.Start <= out[n-1].End {
			out[n-1].End = max(out[n-1].End, r.End)
			continue
		}
		out = append(out, r)
	}
	return out
}
