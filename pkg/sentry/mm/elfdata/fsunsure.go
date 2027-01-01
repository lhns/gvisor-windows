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
	"math"
	"sort"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

const (
	maxFDEs   = 1 << 20
	maxCIE    = 4096
	chunkSize = 64 << 10

	// maxReadBytes bounds what fsUnsureOf reads of one file (in whole chunks).
	maxReadBytes = 4 << 20

	// minGap is the length under which an unsure range is dropped: the gaps
	// between functions that are alignment padding and no table.
	minGap = 16

	// DW_EH_PE encodings.
	peUdata4        = 0x03
	peDatarelSdata4 = 0x3b
)

// refusals counts, by reason, the files for which fsUnsureOf found nothing because
// it did not understand them (every byte is then code, as before the rule).
var refusals sync.Map // string -> *atomic.Int64

// RefusalCount returns how many times fsUnsureOf refused a file for why.
func RefusalCount(why string) int64 {
	if c, ok := refusals.Load(why); ok {
		return c.(*atomic.Int64).Load()
	}
	return 0
}

// no counts a refusal and returns nil.
func no(why string) []Range {
	count(why)
	if profkeys.On {
		profkeys.Count("elfdata: FDE rule off: "+why, 0)
	}
	return nil
}

// count counts a decision for why (RefusalCount).
func count(why string) {
	c, _ := refusals.LoadOrStore(why, new(atomic.Int64))
	c.(*atomic.Int64).Add(1)
}

// fsUnsureOf returns the sorted, disjoint file ranges of the executable code of the
// ELF file r (of size bytes) that no FDE of its .eh_frame covers, or nil. A
// compiler puts constant tables (OpenSSL's P-256 and ChaCha20 ones) in .text
// where no function's unwind information reaches; the platform patches the
// bytes there that decode as syscall or %fs instructions only when the bytes
// around them look like code (gvisor-windows). The FDEs are found through
// PT_GNU_EH_FRAME's binary search table. Gaps under 16 bytes and gaps of padding
// only are left out.
//
// Everything that is not understood returns nil (the platform then treats every
// byte as code, as before) and is counted (RefusalCount): no PT_GNU_EH_FRAME, an
// unusual encoding, a Go binary (no FDEs, its %fs sites must all be patched),
// FDEs over less than half the code, more than 4 MiB to read.
func fsUnsureOf(r io.ReaderAt, size int64) []Range {
	f := &file{r: r, size: uint64(size)}
	if !f.readHeaders() {
		return nil
	}
	return f.fsUnsure()
}

func (f *file) fsUnsure() []Range {
	var hdr *seg
	for i := range f.segs {
		if f.segs[i].typ == ptEHFrame {
			hdr = &f.segs[i]
			break
		}
	}
	if hdr == nil || hdr.filesz < 12 {
		return no("no eh_frame_hdr")
	}
	if f.goSections() {
		return no("go binary")
	}
	code := f.exec
	if _, c, ok := f.fromSections(); ok {
		code = merge(c)
	}
	c := &chunks{f: f, m: map[uint64][]byte{}}
	cov, why := f.fdeRanges(hdr, c)
	if cov == nil {
		return no(why)
	}
	var total, covered uint64
	for _, c := range code {
		total += c.End - c.Start
	}
	for _, c := range clip(cov, code) {
		covered += c.End - c.Start
	}
	if covered*2 < total {
		return no("coverage under half")
	}
	out, ok := c.dropPadding(subtract(code, cov))
	if !ok {
		return no("read cap")
	}
	return out
}

// goSections reports whether the file has Go's sections; also true when the
// section names cannot be read.
func (f *file) goSections() bool {
	sh, state := f.shdrs()
	switch state {
	case shNone:
		return false
	case shBad:
		return true
	}
	le := binary.LittleEndian
	shnum, strndx := uint64(len(sh)/shentSize), uint64(le.Uint16(f.ehdr[62:]))
	if strndx >= shnum {
		return true
	}
	s := sh[strndx*shentSize:]
	off, n := le.Uint64(s[24:]), le.Uint64(s[32:])
	if n > 1<<20 {
		return true
	}
	names := f.read(off, n)
	if names == nil {
		return true
	}
	for i := uint64(0); i < shnum; i++ {
		o := uint64(le.Uint32(sh[i*shentSize:]))
		if o >= n {
			continue
		}
		name := names[o:]
		for j, c := range name {
			if c == 0 {
				name = name[:j]
				break
			}
		}
		if s := string(name); s == ".gopclntab" || s == ".go.buildinfo" {
			return true
		}
	}
	return false
}

// fdeRanges returns the merged file ranges of the code that the FDEs listed in the
// .eh_frame_hdr segment hdr cover; nil and the reason when anything is unusual.
func (f *file) fdeRanges(hdr *seg, c *chunks) ([]Range, string) {
	le := binary.LittleEndian
	h := f.read(hdr.off, 4)
	if h == nil || h[0] != 1 {
		return nil, "eh_frame_hdr version"
	}
	if h[2] != peUdata4 || h[3] != peDatarelSdata4 {
		return nil, "eh_frame_hdr encoding"
	}
	// The .eh_frame pointer is not used: only its size matters.
	ptrLen := encSize(h[1] & 0x0f)
	if h[1] == 0xff || ptrLen != 4 && ptrLen != 8 {
		return nil, "eh_frame_hdr pointer encoding"
	}
	if hdr.filesz < 8+ptrLen {
		return nil, "eh_frame_hdr truncated"
	}
	cb := f.read(hdr.off+4+ptrLen, 4)
	if cb == nil {
		return nil, "eh_frame_hdr truncated"
	}
	count := uint64(le.Uint32(cb))
	if count == 0 {
		return nil, "no FDE"
	}
	// (the table must lie in the segment and in the file)
	if count > maxFDEs || hdr.filesz < 8+ptrLen+count*8 || hdr.off+8+ptrLen+count*8 > f.size {
		return nil, "FDE table too large or truncated"
	}
	table := c.get(hdr.off+8+ptrLen, count*8)
	if table == nil {
		return nil, "read cap"
	}
	cies := map[uint64]byte{}
	var cov []Range
	for i := uint64(0); i < count; i++ {
		begin := int64(hdr.vaddr) + int64(int32(le.Uint32(table[i*8:])))
		fdeVA := int64(hdr.vaddr) + int64(int32(le.Uint32(table[i*8+4:])))
		if begin < 0 || fdeVA < 0 {
			return nil, "FDE address"
		}
		fdeOff, ok := f.offsetOf(uint64(fdeVA))
		if !ok {
			return nil, "FDE outside the segments"
		}
		b := c.get(fdeOff, 8)
		if b == nil {
			return nil, "read cap"
		}
		length, ciePtr := uint64(le.Uint32(b)), uint64(le.Uint32(b[4:]))
		if length == 0xffffffff {
			return nil, "64-bit FDE"
		}
		if ciePtr == 0 || ciePtr > fdeOff+4 {
			return nil, "CIE pointer"
		}
		cieOff := fdeOff + 4 - ciePtr
		enc, seen := cies[cieOff]
		if !seen {
			if enc, ok = c.cie(cieOff); !ok {
				return nil, "CIE"
			}
			cies[cieOff] = enc
		}
		sz := encSize(enc & 0x0f)
		if enc&0x80 != 0 || enc&0x70 != 0 && enc&0x70 != 0x10 || sz != 4 && sz != 8 || length < 4+2*sz {
			return nil, "FDE pointer encoding"
		}
		v := c.get(fdeOff+8, 2*sz)
		if v == nil {
			return nil, "read cap"
		}
		var pc, n int64
		if sz == 4 {
			pc, n = int64(le.Uint32(v)), int64(le.Uint32(v[4:]))
			if enc&0x0f == 0x0b {
				pc = int64(int32(pc))
			}
		} else {
			pc, n = int64(le.Uint64(v)), int64(le.Uint64(v[8:]))
		}
		if enc&0x70 == 0x10 {
			pc += fdeVA + 8
		}
		if pc != begin || n < 0 || n > 1<<32 || begin > math.MaxInt64-n {
			return nil, "FDE does not match the table"
		}
		if n == 0 {
			continue
		}
		o, ok := f.offsetOf(uint64(begin))
		if !ok {
			return nil, "FDE code outside the segments"
		}
		if e, ok := f.offsetOf(uint64(begin + n - 1)); !ok || e != o+uint64(n-1) {
			return nil, "FDE code outside the segments"
		}
		cov = append(cov, Range{o, o + uint64(n)})
		if probeFDEs != nil { // (probe-m6-bcount only)
			*probeFDEs = append(*probeFDEs, Range{o, o + uint64(n)})
		}
	}
	cov = merge(cov)
	if cov == nil {
		return nil, "no FDE"
	}
	return cov, ""
}

// encSize is the size of a DW_EH_PE value format, 0 if it has none that is fixed.
func encSize(format byte) uint64 {
	switch format {
	case 0x00, 0x04, 0x0c:
		return 8
	case 0x03, 0x0b:
		return 4
	case 0x02, 0x0a:
		return 2
	}
	return 0
}

// chunks reads the file in blocks, for the many small reads of the FDEs, up to
// maxReadBytes (or limit, if set).
type chunks struct {
	f     *file
	m     map[uint64][]byte
	bytes uint64
	limit uint64
}

// chunk returns the block at base (a multiple of chunkSize), or nil.
func (c *chunks) chunk(base uint64) []byte {
	if b, ok := c.m[base]; ok {
		return b
	}
	limit := c.limit
	if limit == 0 {
		limit = maxReadBytes
	}
	if c.bytes += chunkSize; c.bytes > limit {
		return nil
	}
	b := c.f.read(base, min(chunkSize, c.f.size-base))
	if b == nil {
		return nil
	}
	c.m[base] = b
	return b
}

func (c *chunks) get(off, n uint64) []byte {
	if n == 0 || off+n < off || off+n > c.f.size {
		return nil
	}
	out := make([]byte, 0, n)
	for o := off; o < off+n; {
		base := o &^ (chunkSize - 1)
		b := c.chunk(base)
		if b == nil {
			return nil
		}
		e := min(off+n, base+uint64(len(b)))
		if e <= o {
			return nil
		}
		out = append(out, b[o-base:e-base]...)
		o = e
	}
	return out
}

// padding is the set of bytes that make up alignment padding: zeros, nops (0x90 and
// the multi-byte forms 66 0f 1f /0, 66 2e 0f 1f ..., with their prefixes and
// operands) and int3.
var padding = func() (p [256]bool) {
	for _, b := range []byte{0x00, 0x90, 0xcc, 0x66, 0x0f, 0x1f, 0x2e, 0x40, 0x44, 0x80, 0x84} {
		p[b] = true
	}
	return
}()

// dropPadding returns the ranges rs without those under minGap bytes and those
// that are padding only. ok is false when the reads exceed the cap.
func (c *chunks) dropPadding(rs []Range) (out []Range, ok bool) {
	for _, r := range rs {
		if r.End-r.Start < minGap {
			continue
		}
		pad := true
		for o := r.Start; pad && o < r.End; o += 64 {
			b := c.get(o, min(64, r.End-o))
			if b == nil {
				return nil, false
			}
			for _, x := range b {
				if !padding[x] {
					pad = false
					break
				}
			}
		}
		if !pad {
			out = append(out, r)
		}
	}
	return out, true
}

// cie parses the CIE at off and returns the FDE pointer encoding of its 'R'
// augmentation (DW_EH_PE_absptr without one).
func (c *chunks) cie(off uint64) (enc byte, ok bool) {
	le := binary.LittleEndian
	b := c.get(off, 8)
	if b == nil {
		return 0, false
	}
	length := uint64(le.Uint32(b))
	if length < 16 || length > maxCIE || le.Uint32(b[4:]) != 0 {
		return 0, false
	}
	body := c.get(off+8, length-4)
	if body == nil || (body[0] != 1 && body[0] != 3) {
		return 0, false
	}
	ver := body[0]
	p := 1
	for p < len(body) && body[p] != 0 {
		p++
	}
	if p >= len(body) || p == 1 || p > 9 || body[1] != 'z' {
		return 0, false
	}
	aug := body[1:p]
	p++
	uleb := func() (uint64, bool) {
		var v uint64
		for s := uint(0); s < 63 && p < len(body); s += 7 {
			x := body[p]
			p++
			v |= uint64(x&0x7f) << s
			if x&0x80 == 0 {
				return v, true
			}
		}
		return 0, false
	}
	if _, ok := uleb(); !ok { // code alignment
		return 0, false
	}
	if _, ok := uleb(); !ok { // data alignment (signed: only its length matters)
		return 0, false
	}
	if ver == 1 {
		p++
	} else if _, ok := uleb(); !ok {
		return 0, false
	}
	alen, ok := uleb()
	if !ok || p > len(body) || alen > uint64(len(body)-p) {
		return 0, false
	}
	data := body[p : p+int(alen)]
	q := 0
	need := func(n int) bool { q += n; return q <= len(data) }
	for _, ch := range aug[1:] {
		switch ch {
		case 'R':
			if !need(1) {
				return 0, false
			}
			enc = data[q-1]
		case 'L':
			if !need(1) {
				return 0, false
			}
		case 'P':
			if !need(1) {
				return 0, false
			}
			sz := encSize(data[q-1] & 0x0f)
			if sz == 0 || !need(int(sz)) {
				return 0, false
			}
		case 'S', 'B':
		default:
			return 0, false
		}
	}
	return enc, true
}

// subtract returns the parts of the ranges rs that the ranges cov (merged) do not cover.
func subtract(rs, cov []Range) []Range {
	var out []Range
	for _, r := range rs {
		cur := r.Start
		for i := sort.Search(len(cov), func(i int) bool { return cov[i].End > r.Start }); i < len(cov) && cov[i].Start < r.End; i++ {
			if cov[i].Start > cur {
				out = append(out, Range{cur, cov[i].Start})
			}
			cur = max(cur, cov[i].End)
		}
		if cur < r.End {
			out = append(out, Range{cur, r.End})
		}
	}
	return out
}

// FDERanges returns the file ranges the FDEs of r's .eh_frame_hdr cover, in its
// table order (each a function's code), or nil if there is no usable table. For
// tools (fsscan).
func FDERanges(r io.ReaderAt, size int64) []Range {
	f := &file{r: r, size: uint64(size)}
	if !f.readHeaders() {
		return nil
	}
	for i := range f.segs {
		if f.segs[i].typ == ptEHFrame && f.segs[i].filesz >= 12 {
			cov, _ := f.fdeRanges(&f.segs[i], &chunks{f: f, m: map[uint64][]byte{}})
			return cov
		}
	}
	return nil
}
