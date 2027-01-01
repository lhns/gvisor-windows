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

//go:build windows && amd64

package winstub

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// Data in text (ADR 0029). An ELF file built with old toolchains has its headers,
// symbol and string tables, relocations and read-only data in the executable
// segment; the Sentry finds them (mm.TextDataHints) and maps the text with
// MapFileText. A piece's data ranges (offsets in the piece) are decoded as nops
// (9-byte ones, for few instructions to decode, then 1-byte ones up to the end),
// so that the decoder is in step where the code resumes and finds no site there,
// and kept from every patch window (patchCode's keep); the bytes go back after.
// as.textData keeps them by the piece's start for the repatches that come later
// (reseam, fixHead).
//
// A piece also has "unsure" ranges: code that no FDE of the file covers, where a
// constant table may sit (OpenSSL's, in .text) and also real code does (musl, glibc's
// clone3 child). An %fs or syscall instruction that starts there is patched as
// anywhere else unless the bytes around it look like data (looksLikeData); then it is
// left as it is and no window covers it, in every mode. A real %fs instruction there
// faults (the base is zero) and the debugger runs it (fsFault); a real syscall dies on
// the tripwire. A patch window never crosses the border of an unsure range.
//
// A piece of the lazy text of a file (walk.go) also has "reach": the runs of
// instructions that the flow of the code that ran can reach. Only the syscall and
// %fs instructions inside them are patched, and no window covers a byte outside
// them; every other site stays as the file has it (compressed data in a packer's
// stub page looks like code).
//
// A piece of lazy anonymous text (ADR 0047) has "starts": the addresses where a
// thread first fetched from it, instruction starts for certain. The decoder resumes
// there, so data before such an entry cannot swallow the instruction (UPX's hatch,
// `syscall; pop %rdx; ret` written right after the data that ends a text segment).
// Its %fs sites are not patched (ADR 0053): a decompressed program keeps its
// read-only data and exception tables in its text pages, and an %fs look-alike
// there is data. A real %fs instruction faults (the base is zero in the rewrite
// modes) and fsFault runs it.

// textInfo is what as.textData keeps of a piece: its data and unsure ranges
// (offsets in the piece), and for a piece of lazy file text (walked) the runs of
// reached instructions; for a piece of lazy anonymous text (anon) the known
// instruction starts.
type textInfo struct {
	data, unsure []rng
	tls          []int64 // GOT slots of static TLS offsets (R_X86_64_TPOFF64), signed offsets from the piece start, sorted
	walked       bool
	reach        []rng
	anon         bool
	starts       []uint64
}

// fsUnsureOn is false with WINSTUB_FDERULE=0: the unsure ranges are ignored, for
// %fs and syscall instructions alike (to compare with the way before them).
var fsUnsureOn = os.Getenv("WINSTUB_FDERULE") != "0"

// longNop is what the decoder sees in place of data, then 0x90 for the rest.
var longNop = [9]byte{0x66, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0}

// MapFileText implements platform.TextDataMapper.MapFileText.
func (as *addressSpace) MapFileText(addr hostarch.Addr, parts []platform.TextPart, at hostarch.AccessType, precommit bool, data, unsure []hostarch.AddrRange, tlsSlots []hostarch.Addr, src platform.TextSource) error {
	if !fsUnsureOn {
		unsure = nil
	}
	if len(parts) == 0 {
		return errors.New("winstub: MapFileText without parts")
	}
	// The parts are adjacent, from addr (ADR 0069). The piece's length is what the
	// content buffer holds; fr stands for it in mapFile.
	at0 := addr
	for _, p := range parts {
		if p.AR.Start != at0 || p.AR.End <= p.AR.Start || p.FR.Length() != uint64(p.AR.Length()) {
			return fmt.Errorf("winstub: MapFileText part %v of %v is not the next %#x bytes", p.AR, p.FR, p.FR.Length())
		}
		at0 = p.AR.End
	}
	fr := memmap.FileRange{Start: parts[0].FR.Start, End: parts[0].FR.Start + uint64(at0-addr)}
	return as.mapFile(addr, parts[0].File, fr, at, precommit, data, unsure, tlsSlots, false, false, false, src, parts)
}

// MapFileLazy implements platform.LazyTextMapper.MapFileLazy.
func (as *addressSpace) MapFileLazy(addr hostarch.Addr, f memmap.File, fr memmap.FileRange, at hostarch.AccessType, precommit, file bool) error {
	return as.mapFile(addr, f, fr, at, precommit, nil, nil, nil, true, file, false, platform.TextSource{}, nil)
}

// relData returns the parts of data inside [lo,hi), as offsets from lo.
func relData(lo, hi uint64, data []hostarch.AddrRange) []rng {
	var out []rng
	for _, d := range data {
		if s, e := max(uint64(d.Start), lo), min(uint64(d.End), hi); s < e {
			out = append(out, rng{s - lo, e - lo})
		}
	}
	return out
}

// memoMin is the length of a data and unsure list from which the piece's lists are
// memoized in its file's TextData (an oat file has 10^4 to 10^5 ranges).
const memoMin = 64

// relMemo is what a piece's data and unsure ranges, relative to its start, come to:
// the lists and the text cache key of them without TLS slots. It depends only on the
// file's ranges and the piece's file offset and length, not on where it is mapped,
// so every address space shares one, kept in the TextData (memmap.TextData.MemoGet)
// and freed with it. It is never changed; the lists have no spare capacity.
type relMemo struct {
	data, unsure []rng
	key          string
}

// pieceRel returns the text info of the piece [lo,hi) without its reach and starts,
// and its text cache key. With a memo (src.TD) the lists are the shared ones and the
// work of making them and the key is done once per piece of a file; a list that is
// not long is made every time.
func pieceRel(lo, hi uint64, data, unsure []hostarch.AddrRange, tls []hostarch.Addr, src platform.TextSource) (textInfo, string) {
	ti := textInfo{tls: relSlots(lo, tls)}
	if td := src.TD; td != nil {
		v, ok := td.MemoGet(src.TDOff, hi-lo)
		if !ok && len(data)+len(unsure) >= memoMin {
			m := &relMemo{data: slices.Clip(relData(lo, hi, data)), unsure: slices.Clip(relData(lo, hi, unsure))}
			m.key = dataKey(textInfo{data: m.data, unsure: m.unsure})
			v = td.MemoPut(src.TDOff, hi-lo, m)
			ok = true
			if profkeys.On && v == any(m) {
				profkeys.Add("winstub: text data memo, new piece (ns column: bytes held by the TextData)", 1, int64(16*(len(m.data)+len(m.unsure))+len(m.key)))
			}
		} else if ok && profkeys.On {
			profkeys.Count("winstub: text data memo, hit", 0)
		}
		if ok {
			m := v.(*relMemo)
			ti.data, ti.unsure = m.data, m.unsure
			if profkeys.On {
				profkeys.Add("winstub: text data ranges of a piece mapped (ns column: bytes referenced per AS)", 1, int64(16*(len(m.data)+len(m.unsure))))
			}
			if len(ti.tls) == 0 {
				return ti, m.key
			}
			return ti, dataKey(ti)
		}
	}
	ti.data, ti.unsure = relData(lo, hi, data), relData(lo, hi, unsure)
	return ti, ""
}

// relSlots returns the slot addresses (sorted) as offsets from lo, the start of the
// piece. The slots are not clipped to the piece: they lie in the GOT.
func relSlots(lo uint64, slots []hostarch.Addr) []int64 {
	var out []int64
	for _, s := range slots {
		out = append(out, int64(uint64(s)-lo))
	}
	return out
}

// dataKey returns the text cache key of the ranges of a piece: a fixed-size string,
// the counts (data, unsure, reach, starts, tls), the walked and anon flags, and the
// SHA-256 of the encoded ranges, starts and slots, streamed into the hash (no copy of
// the ranges is held). Two pieces get one key only if their counts and their 256-bit
// hashes are equal: a collision is taken as impossible. Everything in it is relative
// to the piece start, so the key does not change where the piece is mapped.
func dataKey(ti textInfo) string {
	if ti.empty() {
		return ""
	}
	h := sha256.New()
	var buf [4096]byte
	n := 0
	put := func(v uint64) {
		if n+8 > len(buf) {
			h.Write(buf[:n])
			n = 0
		}
		binary.LittleEndian.PutUint64(buf[n:], v)
		n += 8
	}
	for _, rs := range [][]rng{ti.data, ti.unsure, ti.reach} {
		for _, r := range rs {
			put(r.lo)
			put(r.hi)
		}
	}
	for _, a := range ti.starts {
		put(a)
	}
	for _, a := range ti.tls {
		put(uint64(a))
	}
	h.Write(buf[:n])
	b := make([]byte, 0, 42+sha256.Size)
	for _, c := range []int{len(ti.data), len(ti.unsure), len(ti.reach), len(ti.starts), len(ti.tls)} {
		b = binary.LittleEndian.AppendUint64(b, uint64(c))
	}
	var flags byte
	if ti.walked {
		flags |= 1
	}
	if ti.anon {
		flags |= 2
	}
	b = append(b, flags)
	return string(h.Sum(b))
}

// empty reports whether there are no ranges.
func (ti textInfo) empty() bool {
	return len(ti.data) == 0 && len(ti.unsure) == 0 && len(ti.tls) == 0 && !ti.walked && !ti.anon
}

// shifted returns the ranges of ti after offset by, relative to by.
func (ti textInfo) shifted(by uint64) textInfo {
	var starts []uint64
	for _, a := range ti.starts {
		if a >= by {
			starts = append(starts, a-by)
		}
	}
	var tls []int64
	for _, s := range ti.tls {
		tls = append(tls, s-int64(by))
	}
	return textInfo{shiftData(ti.data, by), shiftData(ti.unsure, by), tls, ti.walked, shiftData(ti.reach, by), ti.anon, starts}
}

// unsureCtx is what patchCode knows of the unsure ranges of the piece in its buffer.
type unsureCtx struct {
	r      []rng  // the ranges, offsets in the buffer, sorted
	lo, hi int    // the piece in the buffer: a range that reaches lo or hi may go on in the next piece
	above  []byte // the original first bytes of the piece above hi, when it is already mapped

	walked bool    // the piece is lazy file text: only reach is patched
	anon   bool    // the piece is lazy anonymous text: no %fs site is patched
	reach  []rng   // the runs of reached instructions, offsets in the buffer, sorted
	starts []int   // known instruction starts, offsets in the buffer
	tls    []int64 // GOT slots of static TLS offsets, offsets from the buffer start (may lie outside it), sorted
}

// isTLSSlot reports whether off, an offset from the start of the buffer, is a slot.
func (u unsureCtx) isTLSSlot(off int64) bool {
	_, ok := slices.BinarySearch(u.tls, off)
	return ok
}

// unsureCtx returns the unsure ranges for a buffer where the piece starts at off
// and ends at hi (it may end beyond the buffer); above: see unsureCtx.
func (ti textInfo) unsureCtx(off, hi int, above []byte) unsureCtx {
	u := unsureCtx{lo: off, hi: hi, above: above, walked: ti.walked, anon: ti.anon}
	for _, r := range ti.reach {
		u.reach = append(u.reach, rng{uint64(off) + r.lo, uint64(off) + r.hi})
	}
	for _, r := range ti.unsure {
		u.r = append(u.r, rng{uint64(off) + r.lo, uint64(off) + r.hi})
	}
	for _, a := range ti.starts {
		u.starts = append(u.starts, off+int(a))
	}
	for _, s := range ti.tls {
		u.tls = append(u.tls, int64(off)+s)
	}
	return u
}

// contains reports whether offset off of the buffer is inside a range.
func (u unsureCtx) contains(off int) bool {
	for _, r := range u.r {
		if int(r.lo) <= off && off < int(r.hi) {
			return true
		}
	}
	return false
}

// inReach reports whether [lo,hi) lies inside one run of reached instructions.
func (u unsureCtx) inReach(lo, hi int) bool { return inRuns(u.reach, lo, hi) }

// inRuns reports whether [lo,hi) lies inside one of the sorted runs r.
func inRuns(r []rng, lo, hi int) bool {
	i := sort.Search(len(r), func(i int) bool { return int(r[i].hi) > lo })
	return i < len(r) && int(r[i].lo) <= lo && hi <= int(r[i].hi)
}

// stops returns the forced decoder boundaries (scanText) of a buffer of n bytes: the
// end of each range that lies inside it, and the start of each run of reached
// instructions and each known start (the decoder is in step with the flow there).
// A range that ends at the end of the piece has no boundary: the code after it is
// in another piece.
func (u unsureCtx) stops(n int) []int {
	var out []int
	for _, r := range u.r {
		if h := int(r.hi); h > 0 && h < n {
			out = append(out, h)
		}
	}
	if len(u.reach) > 0 || len(u.starts) > 0 {
		for _, r := range u.reach {
			if l := int(r.lo); l > 0 && l < n {
				out = append(out, l)
			}
		}
		for _, l := range u.starts {
			if l > 0 && l < n {
				out = append(out, l)
			}
		}
		slices.Sort(out)
		out = slices.Compact(out)
	}
	return out
}

// maskData returns a copy of the bytes of b in the ranges d (offsets in b, from
// off on: d is relative to b[off]) and puts nops there.
func maskData(b []byte, off int, d []rng) []byte {
	var saved []byte
	for _, r := range d {
		lo, hi := off+int(r.lo), min(off+int(r.hi), len(b))
		if lo >= hi {
			continue
		}
		saved = append(saved, b[lo:hi]...)
		i := lo
		for ; i+len(longNop) <= hi; i += len(longNop) {
			copy(b[i:], longNop[:])
		}
		for ; i < hi; i++ {
			b[i] = 0x90
		}
	}
	return saved
}

// unmaskData puts back what maskData saved.
func unmaskData(b []byte, off int, d []rng, saved []byte) {
	for _, r := range d {
		lo, hi := off+int(r.lo), min(off+int(r.hi), len(b))
		if lo >= hi {
			continue
		}
		saved = saved[copy(b[lo:hi], saved):]
	}
}

// keepData returns d as patchCode keep ranges of a buffer where the piece starts
// at off.
func keepData(off int, d []rng, keep []rng) []rng {
	for _, r := range d {
		keep = append(keep, rng{uint64(off) + r.lo, uint64(off) + r.hi})
	}
	return keep
}

// shiftData returns the ranges of d after offset by, relative to by.
func shiftData(d []rng, by uint64) []rng {
	var out []rng
	for _, r := range d {
		if r.hi > by {
			out = append(out, rng{max(r.lo, by) - by, r.hi - by})
		}
	}
	return out
}
