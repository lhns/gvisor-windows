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

// Package elfdata finds the data that an x86-64 ELF file places in its executable
// segments (gvisor-windows, ADR 0029). Old toolchains (and -z noseparate-code) put
// the ELF and program headers, .dynsym, .dynstr, the relocations, .rodata and
// .eh_frame in the same R E segment as .text; a platform that patches the code it
// maps must leave those bytes alone.
//
// The ranges only ever shrink what is scanned as code, so an error in them costs
// the code they wrongly cover: every check that fails returns nil (scan it all).
package elfdata

import (
	"encoding/binary"
	"io"
	"sort"
	"time"

	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// lazyWhy and lazyNotELF are the decisions counted (RefusalCount) for a lazy file.
const (
	lazyWhy    = "lazy: no sections and no .eh_frame_hdr"
	lazyNotELF = "lazy: not an x86-64 ELF file with executable segments"
)

// Range is a range of file offsets [Start, End).
type Range struct{ Start, End uint64 }

const (
	ptLoad      = 1
	ptDynamic   = 2
	ptInterp    = 3
	ptNote      = 4
	ptPhdr      = 6
	ptEHFrame   = 0x6474e550
	ptProperty  = 0x6474e553
	pfX         = 1
	shtNull     = 0
	shtNobits   = 8
	shfAlloc    = 2
	shfExec     = 4
	ehdrSize    = 64
	phentSize   = 56
	shentSize   = 64
	maxPhnum    = 256
	maxShnum    = 8192
	maxDynamic  = 4096
	maxHashSyms = 1 << 22
)

type seg struct{ typ, flags, off, vaddr, filesz uint64 }

type file struct {
	r     io.ReaderAt
	size  uint64
	entry uint64
	phoff uint64
	phnum uint64
	segs  []seg
	exec  []Range // file ranges of the executable PT_LOAD segments
	ehdr  []byte  // the ELF header

	oatT0 time.Time // when oatGaps started (only with profkeys.On)

	sh      []byte // the section header table (shdrs)
	shState int
}

// Analyze returns what ranges and fsUnsureOf return for r, reading the headers once,
// and whether the file is lazy: it has neither usable section headers nor
// PT_GNU_EH_FRAME, so nothing tells its code from its data (a UPX-packed program
// puts its compressed payload in the segment with its stub) and the platform
// patches only the pages that run. Then data and unsure are nil. A Go binary has
// sections, so it is not lazy.
//
// A file that is not an x86-64 ELF file with executable segments is lazy too
// (ADR 0059): nothing tells its code from its data either. A .NET assembly is a PE
// file whose executable section holds its metadata and IL next to its precompiled
// code; patching the look-alikes in them corrupted the metadata.
func Analyze(r io.ReaderAt, size int64) (data, unsure []Range, lazy bool) {
	f := &file{r: r, size: uint64(size)}
	why := ""
	switch {
	case !f.readHeaders():
		why = lazyNotELF
	case f.lazy():
		why = lazyWhy
	default:
		return f.dataRanges(), f.fsUnsure(), false
	}
	count(why)
	if profkeys.On {
		profkeys.Count("elfdata: "+why, 0)
	}
	return nil, nil, true
}

// lazy reports whether the file has no usable section headers and no
// PT_GNU_EH_FRAME.
func (f *file) lazy() bool {
	if _, state := f.shdrs(); state == shOK {
		return false
	}
	for _, s := range f.segs {
		if s.typ == ptEHFrame {
			return false
		}
	}
	return true
}

// States of the section header table (file.shdrs).
const (
	shNone = iota + 1 // the file has none
	shBad             // it is unusable
	shOK
)

// shdrs returns the section header table and its state, read once.
func (f *file) shdrs() ([]byte, int) {
	if f.shState != 0 {
		return f.sh, f.shState
	}
	le := binary.LittleEndian
	shoff, shnum := le.Uint64(f.ehdr[40:]), uint64(le.Uint16(f.ehdr[60:]))
	switch {
	case shoff == 0 || shnum == 0:
		f.shState = shNone
	case shnum > maxShnum || le.Uint16(f.ehdr[58:]) != shentSize:
		f.shState = shBad
	default:
		if f.sh = f.read(shoff, shnum*shentSize); f.sh == nil {
			f.shState = shBad
		} else {
			f.shState = shOK
		}
	}
	return f.sh, f.shState
}

// ranges returns the sorted, disjoint file ranges of the executable PT_LOAD
// segments of the ELF file r (of size bytes) that hold data, or nil if there are
// none, r is not an x86-64 ELF file or its headers are inconsistent. With section
// headers, the data are all bytes outside the executable sections (dataRanges);
// without, the headers and what the program headers and the dynamic table locate.
func ranges(r io.ReaderAt, size int64) []Range {
	f := &file{r: r, size: uint64(size)}
	if !f.readHeaders() {
		return nil
	}
	return f.dataRanges()
}

func (f *file) dataRanges() []Range {
	data, code, ok := f.fromSections()
	if ok {
		// Every byte outside the executable sections is data (ADR 0086 amendment):
		// besides the tables and read-only data, the non-allocated sections an
		// image maps with its code (the vDSO's .symtab and .strtab), the next
		// segment's bytes in the last page of the code (.got) and gaps between
		// sections. A 0x65 there decodes as a %gs instruction. Only the executable
		// mappings ever look at these ranges.
		code = merge(code)
		if e, ok := f.offsetOf(f.entry); f.entry == 0 || ok && inRanges(code, e) {
			return subtract([]Range{{0, f.size}}, code) // (past the end of the file a page holds zeros)
		}
	}
	if !ok {
		data, ok = f.fromDynamic()
		if !ok {
			return nil
		}
	}
	data = clip(merge(data), f.exec)
	// The entry point and every executable section stay code.
	if e, ok := f.offsetOf(f.entry); ok && f.entry != 0 {
		code = append(code, Range{e, e + 1})
	}
	for _, c := range code {
		for _, d := range data {
			if d.Start < c.End && c.Start < d.End {
				return nil
			}
		}
	}
	if len(data) == 0 {
		return nil
	}
	return data
}

func (f *file) read(off, n uint64) []byte {
	if n == 0 || off+n < off || off+n > f.size {
		return nil
	}
	b := make([]byte, n)
	if _, err := f.r.ReadAt(b, int64(off)); err != nil {
		return nil
	}
	return b
}

func (f *file) readHeaders() bool {
	h := f.read(0, ehdrSize)
	if h == nil || string(h[:4]) != "\x7fELF" || h[4] != 2 || h[5] != 1 || binary.LittleEndian.Uint16(h[18:]) != 62 {
		return false
	}
	le := binary.LittleEndian
	f.ehdr = h
	f.entry = le.Uint64(h[24:])
	f.phoff = le.Uint64(h[32:])
	f.phnum = uint64(le.Uint16(h[56:]))
	if le.Uint16(h[54:]) != phentSize || f.phnum == 0 || f.phnum > maxPhnum {
		return false
	}
	ph := f.read(f.phoff, f.phnum*phentSize)
	if ph == nil {
		return false
	}
	for i := uint64(0); i < f.phnum; i++ {
		p := ph[i*phentSize:]
		s := seg{typ: uint64(le.Uint32(p)), flags: uint64(le.Uint32(p[4:])), off: le.Uint64(p[8:]), vaddr: le.Uint64(p[16:]), filesz: le.Uint64(p[32:])}
		if s.off+s.filesz < s.off {
			return false
		}
		f.segs = append(f.segs, s)
		if s.typ == ptLoad && s.flags&pfX != 0 && s.filesz != 0 {
			f.exec = append(f.exec, Range{s.off, s.off + s.filesz})
		}
	}
	f.exec = clip(merge(f.exec), []Range{{0, f.size}})
	return len(f.exec) != 0
}

// offsetOf returns the file offset of the virtual address va, in a PT_LOAD
// segment's file part.
func (f *file) offsetOf(va uint64) (uint64, bool) {
	for _, s := range f.segs {
		if s.typ == ptLoad && va >= s.vaddr && va-s.vaddr < s.filesz {
			return s.off + (va - s.vaddr), true
		}
	}
	return 0, false
}

// headers is the ELF header and the program header table.
func (f *file) headers() []Range {
	return []Range{{0, ehdrSize}, {f.phoff, f.phoff + f.phnum*phentSize}}
}

// fromSections returns the allocated non-executable sections (and the headers) as
// data and the executable sections as code; ok is false without usable section
// headers.
func (f *file) fromSections() (data, code []Range, ok bool) {
	le := binary.LittleEndian
	sh, state := f.shdrs()
	if state != shOK || le.Uint32(sh[4:]) != shtNull {
		return nil, nil, false
	}
	shnum := uint64(len(sh) / shentSize)
	data = f.headers()
	for i := uint64(1); i < shnum; i++ {
		s := sh[i*shentSize:]
		typ, flags, addr, off, size := le.Uint32(s[4:]), le.Uint64(s[8:]), le.Uint64(s[16:]), le.Uint64(s[24:]), le.Uint64(s[32:])
		if flags&shfAlloc == 0 || typ == shtNobits || size == 0 {
			continue
		}
		if off+size < off || off+size > f.size {
			return nil, nil, false
		}
		// The section must be where its segment loads it.
		if o, ok := f.offsetOf(addr); !ok || o != off {
			if flags&shfExec != 0 {
				return nil, nil, false
			}
			continue
		}
		r := Range{off, off + size}
		if flags&shfExec != 0 {
			code = append(code, r)
		} else {
			data = append(data, r)
		}
	}
	if len(code) == 0 {
		return nil, nil, false // (a file whose code no section describes)
	}
	return data, code, true
}

// fromDynamic returns, for a file without section headers, the headers, the
// ranges of PT_INTERP, PT_NOTE, PT_DYNAMIC, PT_GNU_EH_FRAME and PT_GNU_PROPERTY
// and the dynamic tables whose sizes the dynamic table gives or implies.
func (f *file) fromDynamic() ([]Range, bool) {
	data := f.headers()
	var dyn *seg
	for i, s := range f.segs {
		switch s.typ {
		case ptInterp, ptNote, ptEHFrame, ptProperty, ptDynamic, ptPhdr:
			data = append(data, Range{s.off, s.off + s.filesz})
		}
		if s.typ == ptDynamic {
			dyn = &f.segs[i]
		}
	}
	if dyn == nil {
		return data, true
	}
	n := min(dyn.filesz/16, maxDynamic)
	b := f.read(dyn.off, n*16)
	if b == nil {
		return nil, false
	}
	le := binary.LittleEndian
	tags := map[uint64]uint64{}
	for i := uint64(0); i < n; i++ {
		t, v := le.Uint64(b[i*16:]), le.Uint64(b[i*16+8:])
		if t == 0 {
			break
		}
		if _, dup := tags[t]; !dup {
			tags[t] = v
		}
	}
	const (
		dtHash, dtStrtab, dtSymtab, dtRela, dtRelasz, dtStrsz, dtSyment = 4, 5, 6, 7, 8, 10, 11
		dtRel, dtRelsz, dtJmprel, dtPltrelsz, dtPltrel                  = 17, 18, 23, 2, 20
		dtGnuHash, dtVersym                                             = 0x6ffffef5, 0x6ffffff0
	)
	add := func(va, size uint64) {
		if o, ok := f.offsetOf(va); ok && size != 0 && o+size > o {
			data = append(data, Range{o, o + size})
		}
	}
	tab := func(t, sz uint64) {
		if va, ok := tags[t]; ok {
			add(va, tags[sz])
		}
	}
	tab(dtStrtab, dtStrsz)
	tab(dtRela, dtRelasz)
	tab(dtRel, dtRelsz)
	tab(dtJmprel, dtPltrelsz)
	nsyms := uint64(0)
	if va, ok := tags[dtHash]; ok {
		if o, ok := f.offsetOf(va); ok {
			if h := f.read(o, 8); h != nil {
				nb, nc := uint64(le.Uint32(h)), uint64(le.Uint32(h[4:]))
				if nb+nc < maxHashSyms {
					add(va, (2+nb+nc)*4)
					nsyms = nc
				}
			}
		}
	}
	if va, ok := tags[dtGnuHash]; ok {
		if size, ns, ok := f.gnuHash(va); ok {
			add(va, size)
			nsyms = max(nsyms, ns)
		}
	}
	if ent := tags[dtSyment]; nsyms != 0 && (ent == 24 || ent == 0) {
		if va, ok := tags[dtSymtab]; ok {
			add(va, nsyms*24)
		}
		if va, ok := tags[dtVersym]; ok {
			add(va, nsyms*2)
		}
	}
	return data, true
}

// gnuHash returns the size of the DT_GNU_HASH table at va and the number of
// symbols it implies.
func (f *file) gnuHash(va uint64) (size, nsyms uint64, ok bool) {
	o, ok := f.offsetOf(va)
	if !ok {
		return 0, 0, false
	}
	le := binary.LittleEndian
	h := f.read(o, 16)
	if h == nil {
		return 0, 0, false
	}
	nb, symoff, bloom := uint64(le.Uint32(h)), uint64(le.Uint32(h[4:])), uint64(le.Uint32(h[8:]))
	if nb == 0 || nb > maxHashSyms || bloom > maxHashSyms {
		return 0, 0, false
	}
	bo := o + 16 + bloom*8
	bk := f.read(bo, nb*4)
	if bk == nil {
		return 0, 0, false
	}
	last := uint64(0)
	for i := uint64(0); i < nb; i++ {
		last = max(last, uint64(le.Uint32(bk[i*4:])))
	}
	nsyms = symoff
	if last >= symoff {
		// The chain of the last bucket ends at the last symbol (low bit set).
		co := bo + nb*4
		const chunk = 256
	walk:
		for i := last; ; i += chunk {
			if i-symoff > maxHashSyms {
				return 0, 0, false
			}
			n := min(chunk, (f.size-min(f.size, co+(i-symoff)*4))/4)
			c := f.read(co+(i-symoff)*4, n*4)
			if c == nil {
				return 0, 0, false
			}
			for j := uint64(0); j < n; j++ {
				if le.Uint32(c[j*4:])&1 != 0 {
					nsyms = i + j + 1
					break walk
				}
			}
		}
	}
	return 16 + bloom*8 + nb*4 + (nsyms-symoff)*4, nsyms, true
}

// merge sorts rs and joins the ranges that overlap or touch.
func merge(rs []Range) []Range {
	var out []Range
	sort.Slice(rs, func(i, j int) bool { return rs[i].Start < rs[j].Start })
	for _, r := range rs {
		if r.Start >= r.End {
			continue
		}
		if n := len(out); n > 0 && r.Start <= out[n-1].End {
			out[n-1].End = max(out[n-1].End, r.End)
			continue
		}
		out = append(out, r)
	}
	return out
}

// inRanges reports whether off lies in one of the sorted ranges rs.
func inRanges(rs []Range, off uint64) bool {
	i := sort.Search(len(rs), func(i int) bool { return rs[i].End > off })
	return i < len(rs) && rs[i].Start <= off
}

// clip returns the parts of rs (merged) inside the ranges of in (merged).
func clip(rs, in []Range) []Range {
	var out []Range
	for _, r := range rs {
		for _, x := range in {
			if s, e := max(r.Start, x.Start), min(r.End, x.End); s < e {
				out = append(out, Range{s, e})
			}
		}
	}
	return merge(out)
}

// Limits and constants of TLSSlots.
const (
	maxRela     = 1 << 22
	maxTLSSlots = 1 << 16
	rTPOFF64    = 18 // R_X86_64_TPOFF64
	relaEnt     = 24
)

// TLSSlots returns the sorted positions of the GOT slots of the x86-64 ELF file r
// that the dynamic relocations (DT_RELA) fill with a static TLS offset
// (R_X86_64_TPOFF64: the slot of an initial-exec `mov x@gottpoff(%rip),%reg`), or
// nil. A position is vaddr - (v - o), v and o the vaddr and file offset of the
// executable PT_LOAD segments, so that a mapping of file offset o at address a puts
// the slot at a + (position - o). Static TLS offsets are negative (x86-64 TLS
// variant II), which the platform relies on to know that %fs:(reg) faults without a
// base. Unlike ranges, a mistake here keeps a site native that must not be, so every
// doubt returns nil: more than one delta among the executable segments, a duplicate
// or odd DT_RELA tag, a table that does not fit the file, too many entries, or
// another relocation on the same slot.
func TLSSlots(r io.ReaderAt, size int64) []uint64 {
	f := &file{r: r, size: uint64(size)}
	if !f.readHeaders() {
		return nil
	}
	return f.tlsSlots()
}

func (f *file) tlsSlots() []uint64 {
	// The one delta between vaddr and file offset of the executable segments.
	var delta uint64
	have := false
	for _, s := range f.segs {
		if s.typ != ptLoad || s.flags&pfX == 0 || s.filesz == 0 {
			continue
		}
		if d := s.vaddr - s.off; !have {
			delta, have = d, true
		} else if d != delta {
			return nil
		}
	}
	var dyn *seg
	for i, s := range f.segs {
		if s.typ == ptDynamic {
			if dyn != nil {
				return nil
			}
			dyn = &f.segs[i]
		}
	}
	if !have || dyn == nil {
		return nil
	}
	n := dyn.filesz / 16
	if n > maxDynamic {
		return nil
	}
	b := f.read(dyn.off, n*16)
	if b == nil {
		return nil
	}
	le := binary.LittleEndian
	const dtNull, dtRela, dtRelasz, dtRelaent = 0, 7, 8, 9
	var rela, relasz, relaent uint64
	var seen [3]bool
	for i := uint64(0); i < n; i++ {
		t, v := le.Uint64(b[i*16:]), le.Uint64(b[i*16+8:])
		if t == dtNull {
			break
		}
		var p *uint64
		var k int
		switch t {
		case dtRela:
			p, k = &rela, 0
		case dtRelasz:
			p, k = &relasz, 1
		case dtRelaent:
			p, k = &relaent, 2
		default:
			continue
		}
		if seen[k] {
			return nil
		}
		seen[k], *p = true, v
	}
	if !seen[0] || !seen[1] || relasz == 0 || seen[2] && relaent != relaEnt || relasz%relaEnt != 0 || relasz/relaEnt > maxRela {
		return nil
	}
	start, ok := f.offsetOf(rela)
	if !ok || start+relasz < start || start+relasz > f.size {
		return nil
	}
	// The table must lie in one segment's file part.
	if end, ok := f.offsetOf(rela + relasz - 1); !ok || end-start != relasz-1 {
		return nil
	}
	var slots []uint64
	set := map[uint64]bool{}
	if !f.eachRela(start, relasz, func(off, info uint64) bool {
		if uint32(info) != rTPOFF64 {
			return true
		}
		if len(slots) == maxTLSSlots {
			return false
		}
		if !set[off] {
			set[off] = true
			slots = append(slots, off)
		}
		return true
	}) || len(slots) == 0 {
		return nil
	}
	// No other relocation may fill one of the slots.
	if !f.eachRela(start, relasz, func(off, info uint64) bool {
		return uint32(info) == rTPOFF64 || !set[off]
	}) {
		return nil
	}
	sort.Slice(slots, func(i, j int) bool { return slots[i] < slots[j] })
	for i := range slots {
		slots[i] -= delta
	}
	return slots
}

// eachRela calls fn with r_offset and r_info of each Elf64_Rela of the table of size
// bytes at file offset start, until it returns false (then eachRela returns false,
// as it does for a read error).
func (f *file) eachRela(start, size uint64, fn func(off, info uint64) bool) bool {
	const chunk = 4096 * relaEnt
	le := binary.LittleEndian
	for done := uint64(0); done < size; done += chunk {
		b := f.read(start+done, min(chunk, size-done))
		if b == nil {
			return false
		}
		for i := 0; i+relaEnt <= len(b); i += relaEnt {
			if !fn(le.Uint64(b[i:]), le.Uint64(b[i+8:])) {
				return false
			}
		}
	}
	return true
}
