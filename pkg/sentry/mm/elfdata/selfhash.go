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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"io"
)

// BoringCrypto, the FIPS module of BoringSSL (every Android libcrypto.so), hashes
// its own text and read-only data when it loads and aborts if the HMAC differs from
// the one it holds (gvisor-windows, ADR 0084). A platform that patches the code of
// the process then needs the HMAC of the patched module in the process's copy of
// that value. SelfHashOf finds the module and the value in the file.

const (
	pfW = 2

	// The module's bounds, exported by BoringSSL in .dynsym.
	symTextStart   = "BORINGSSL_bcm_text_start"
	symTextEnd     = "BORINGSSL_bcm_text_end"
	symRodataStart = "BORINGSSL_bcm_rodata_start"
	symRodataEnd   = "BORINGSSL_bcm_rodata_end"

	maxModuleText   = 32 << 20 // redroid 15's is 347 KB
	maxModuleRodata = 4 << 20  // and 16 KB
	maxHashChain    = 1 << 16
	searchChunk     = 1 << 20

	dtHashTag, dtStrtabTag, dtSymtabTag, dtGnuHashTag = 4, 5, 6, 0x6ffffef5
	symEnt                                            = 24
)

// Why a file with BoringCrypto's first symbol gets no SelfHash (counted).
const (
	selfNoBounds  = "selfhash: the module bounds are not usable"
	selfNoMatch   = "selfhash: the module's HMAC is not in the file"
	selfManyMatch = "selfhash: the module's HMAC is in the file more than once"
)

// SelfHash is where a BoringCrypto module and its HMAC are in a file (file offsets).
type SelfHash struct {
	TextOff, TextLen     uint64
	RodataOff, RodataLen uint64
	HashOff              uint64
	Rodata               []byte   // the range as the file has it
	Sum                  [32]byte // the HMAC of the module as the file has it, found at HashOff
}

// SelfHashOf returns the BoringCrypto module of the x86-64 ELF file r (of size
// bytes), or nil: the file must export BORINGSSL_bcm_text_start, _end,
// BORINGSSL_bcm_rodata_start and _end in .dynsym, and its read-only segments must
// hold the module's HMAC (HMAC-SHA256, a key of 64 zero bytes, the message
// le64(len text) || text || le64(len rodata) || rodata) exactly once, in a segment
// that is not executable. A file without the first symbol costs a few reads of its
// dynamic symbol table; a file with it, one read of the module and of the read-only
// segments, once.
func SelfHashOf(r io.ReaderAt, size int64) *SelfHash {
	f := &file{r: r, size: uint64(size)}
	if !f.readHeaders() {
		return nil
	}
	d, ok := f.dynInfo()
	if !ok {
		return nil
	}
	ts, ok := f.symbol(d, symTextStart)
	if !ok {
		return nil // (the usual case)
	}
	var v [3]uint64
	for i, name := range []string{symTextEnd, symRodataStart, symRodataEnd} {
		if v[i], ok = f.symbol(d, name); !ok {
			return f.noSelfHash(selfNoBounds)
		}
	}
	te, rs, re := v[0], v[1], v[2]
	text, tok := f.rangeIn(ts, te, pfX, maxModuleText)
	rodata, rok := f.rangeIn(rs, re, 0, maxModuleRodata)
	if !tok || !rok {
		return f.noSelfHash(selfNoBounds)
	}
	tb, rb := f.read(text.Start, text.End-text.Start), f.read(rodata.Start, rodata.End-rodata.Start)
	if tb == nil || rb == nil {
		return f.noSelfHash(selfNoBounds)
	}
	sh := &SelfHash{
		TextOff: text.Start, TextLen: text.End - text.Start,
		RodataOff: rodata.Start, RodataLen: rodata.End - rodata.Start,
		Rodata: rb,
	}
	sh.Sum = ModuleHMAC(tb, rb)
	var hits []uint64
	for _, s := range f.segs {
		if s.typ == ptLoad && s.flags&pfW == 0 && s.filesz != 0 {
			hits = f.find(hits, s.off, s.off+s.filesz, sh.Sum[:])
		}
	}
	switch len(hits) {
	case 0:
		return f.noSelfHash(selfNoMatch)
	case 1:
	default:
		return f.noSelfHash(selfManyMatch)
	}
	sh.HashOff = hits[0]
	// The value must not be code (a write there would unpatch a text piece).
	for _, e := range f.exec {
		if e.Start <= sh.HashOff && sh.HashOff < e.End {
			return f.noSelfHash(selfNoMatch)
		}
	}
	return sh
}

func (f *file) noSelfHash(why string) *SelfHash {
	count(why)
	return nil
}

// ModuleHMAC returns the HMAC BoringCrypto computes over a module: HMAC-SHA256
// with a key of 64 zero bytes of le64(len text) || text || le64(len rodata) ||
// rodata.
func ModuleHMAC(text, rodata []byte) [32]byte {
	mac := hmac.New(sha256.New, make([]byte, 64))
	var l [8]byte
	binary.LittleEndian.PutUint64(l[:], uint64(len(text)))
	mac.Write(l[:])
	mac.Write(text)
	binary.LittleEndian.PutUint64(l[:], uint64(len(rodata)))
	mac.Write(l[:])
	mac.Write(rodata)
	var sum [32]byte
	mac.Sum(sum[:0])
	return sum
}

// rangeIn returns the file range of the virtual addresses [lo,hi), which must lie
// in one PT_LOAD segment with the flag bit want set (0: any) and with no write
// permission, and be at most limit bytes.
func (f *file) rangeIn(lo, hi uint64, want uint64, limit uint64) (Range, bool) {
	if lo >= hi || hi-lo > limit {
		return Range{}, false
	}
	for _, s := range f.segs {
		if s.typ != ptLoad || s.flags&pfW != 0 || s.flags&want != want || lo < s.vaddr || hi-s.vaddr > s.filesz {
			continue
		}
		o := s.off + (lo - s.vaddr)
		return Range{o, o + (hi - lo)}, o+(hi-lo) <= f.size
	}
	return Range{}, false
}

// find appends to hits the file offsets in [lo,hi) where pat occurs.
func (f *file) find(hits []uint64, lo, hi uint64, pat []byte) []uint64 {
	for pos := lo; pos < hi; pos += searchChunk {
		n := min(searchChunk+uint64(len(pat))-1, hi-pos)
		b := f.read(pos, n)
		for i := 0; b != nil; {
			j := bytes.Index(b[i:], pat)
			if j < 0 || uint64(i+j) >= searchChunk {
				break // (a match that starts in the next chunk is found there)
			}
			hits = append(hits, pos+uint64(i+j))
			i += j + 1
		}
	}
	return hits
}

// dynInfo is what the lookup of a dynamic symbol needs of the dynamic table: the
// virtual addresses of the symbol table, the string table and the hash tables.
type dynInfo struct{ hash, gnuHash, symtab, strtab uint64 }

func (f *file) dynInfo() (d dynInfo, ok bool) {
	var dyn *seg
	for i, s := range f.segs {
		if s.typ == ptDynamic {
			if dyn != nil {
				return d, false
			}
			dyn = &f.segs[i]
		}
	}
	if dyn == nil {
		return d, false
	}
	n := min(dyn.filesz/16, maxDynamic)
	b := f.read(dyn.off, n*16)
	if b == nil {
		return d, false
	}
	le := binary.LittleEndian
	for i := uint64(0); i < n; i++ {
		t, v := le.Uint64(b[i*16:]), le.Uint64(b[i*16+8:])
		switch t {
		case 0:
			return d, d.symtab != 0 && d.strtab != 0 && (d.hash != 0 || d.gnuHash != 0)
		case dtHashTag:
			d.hash = v
		case dtGnuHashTag:
			d.gnuHash = v
		case dtSymtabTag:
			d.symtab = v
		case dtStrtabTag:
			d.strtab = v
		}
	}
	return d, false
}

// symbol returns the value (a virtual address) of the defined dynamic symbol name.
func (f *file) symbol(d dynInfo, name string) (uint64, bool) {
	if d.gnuHash != 0 {
		return f.gnuSymbol(d, name)
	}
	return f.sysvSymbol(d, name)
}

// symAt returns the value of symbol idx if it is defined and called name.
func (f *file) symAt(d dynInfo, idx uint64, name string) (uint64, bool) {
	so, ok := f.offsetOf(d.symtab)
	if !ok || idx > maxHashSyms {
		return 0, false
	}
	s := f.read(so+idx*symEnt, symEnt)
	if s == nil {
		return 0, false
	}
	le := binary.LittleEndian
	nameOff, shndx, value := uint64(le.Uint32(s)), le.Uint16(s[6:]), le.Uint64(s[8:])
	no, ok := f.offsetOf(d.strtab + nameOff)
	if !ok || shndx == 0 {
		return 0, false
	}
	got := f.read(no, uint64(len(name))+1)
	if got == nil || string(got) != name+"\x00" {
		return 0, false
	}
	return value, true
}

// gnuSymbol looks name up in the DT_GNU_HASH table (the bloom filter is not used).
func (f *file) gnuSymbol(d dynInfo, name string) (uint64, bool) {
	o, ok := f.offsetOf(d.gnuHash)
	if !ok {
		return 0, false
	}
	h := f.read(o, 16)
	if h == nil {
		return 0, false
	}
	le := binary.LittleEndian
	nb, symoff, bloom := uint64(le.Uint32(h)), uint64(le.Uint32(h[4:])), uint64(le.Uint32(h[8:]))
	if nb == 0 || nb > maxHashSyms || bloom > maxHashSyms {
		return 0, false
	}
	hv := uint32(5381)
	for i := 0; i < len(name); i++ {
		hv = hv*33 + uint32(name[i])
	}
	buckets := o + 16 + bloom*8
	b := f.read(buckets+uint64(hv)%nb*4, 4)
	if b == nil {
		return 0, false
	}
	idx := uint64(le.Uint32(b))
	if idx < symoff {
		return 0, false
	}
	chain := buckets + nb*4
	for n := 0; n < maxHashChain; n, idx = n+1, idx+1 {
		c := f.read(chain+(idx-symoff)*4, 4)
		if c == nil {
			return 0, false
		}
		cv := le.Uint32(c)
		if cv|1 == hv|1 {
			if v, ok := f.symAt(d, idx, name); ok {
				return v, true
			}
		}
		if cv&1 != 0 {
			break
		}
	}
	return 0, false
}

// sysvSymbol looks name up in the DT_HASH table.
func (f *file) sysvSymbol(d dynInfo, name string) (uint64, bool) {
	o, ok := f.offsetOf(d.hash)
	if !ok {
		return 0, false
	}
	h := f.read(o, 8)
	if h == nil {
		return 0, false
	}
	le := binary.LittleEndian
	nb, nc := uint64(le.Uint32(h)), uint64(le.Uint32(h[4:]))
	if nb == 0 || nb+nc > maxHashSyms {
		return 0, false
	}
	hv := uint32(0)
	for i := 0; i < len(name); i++ {
		hv = hv<<4 + uint32(name[i])
		hv ^= (hv & 0xf0000000) >> 24
		hv &^= 0xf0000000
	}
	b := f.read(o+8+uint64(hv)%nb*4, 4)
	if b == nil {
		return 0, false
	}
	idx := uint64(le.Uint32(b))
	for n := 0; idx != 0 && idx < nc && n < maxHashChain; n++ {
		if v, ok := f.symAt(d, idx, name); ok {
			return v, true
		}
		c := f.read(o+8+nb*4+idx*4, 4)
		if c == nil {
			return 0, false
		}
		idx = uint64(le.Uint32(c))
	}
	return 0, false
}
