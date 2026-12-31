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
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
)

// The encoding of a patched-text entry for the cache on disk (ADR 0067).
//
// body = version, the SHA-256 of the original bytes (filled in by the writer: an
// entry that keeps its bytes has no digest yet), then every field of the entry and of
// its delta (patchSnap), then the bytes of the text sections in the order of
// patchSnap.texts. The key is not in the body: the record carries it (textdisk_windows.go)
// and the MAC covers it. The original bytes are never stored, only their digest: the
// loaded entry is a digest entry (ADR 0066), compared with the text by digest.
//
// Not stored, and why (the reflection test of textdisk_codec_windows_test.go lists every
// field of every type and its class; a new field fails it until it has one):
//   - textEntry.orig (the digest is), users and dropped (runtime), key (the record's);
//   - textView.sec and id (a section is created at load), fix and delta (only a relocated
//     copy has them, and none is stored);
//   - patchSnap.veneers and sharedRec.v (found in the registry at load).

const (
	diskCodecVersion = 1
	diskSumOff       = 1 // offset of the digest in the body
	diskMetaHead     = diskSumOff + 32
)

type enc struct{ b []byte }

func (e *enc) u8(v byte)      { e.b = append(e.b, v) }
func (e *enc) uv(v uint64)    { e.b = binary.AppendUvarint(e.b, v) }
func (e *enc) iv(v int64)     { e.b = binary.AppendVarint(e.b, v) }
func (e *enc) h32(h [32]byte) { e.b = append(e.b, h[:]...) }
func (e *enc) bl(v bool) {
	if v {
		e.u8(1)
	} else {
		e.u8(0)
	}
}
func (e *enc) bytes(v []byte) { e.uv(uint64(len(v))); e.b = append(e.b, v...) }
func (e *enc) str(s string)   { e.uv(uint64(len(s))); e.b = append(e.b, s...) }
func (e *enc) rngs(l []rng) {
	e.uv(uint64(len(l)))
	for _, r := range l {
		e.uv(r.lo)
		e.uv(r.hi)
	}
}
func (e *enc) u64s(l []uint64) {
	e.uv(uint64(len(l)))
	for _, v := range l {
		e.uv(v)
	}
}
func (e *enc) fsKey(k fsKey) { e.uv(k.addr); e.h32(k.h) }

type dec struct {
	b   []byte
	err error
}

var errShort = errors.New("short or malformed entry")

func (d *dec) fail() {
	if d.err == nil {
		d.err = errShort
	}
	d.b = nil
}

func (d *dec) u8() byte {
	if len(d.b) < 1 {
		d.fail()
		return 0
	}
	v := d.b[0]
	d.b = d.b[1:]
	return v
}

func (d *dec) uv() uint64 {
	v, n := binary.Uvarint(d.b)
	if n <= 0 {
		d.fail()
		return 0
	}
	d.b = d.b[n:]
	return v
}

func (d *dec) iv() int64 {
	v, n := binary.Varint(d.b)
	if n <= 0 {
		d.fail()
		return 0
	}
	d.b = d.b[n:]
	return v
}

func (d *dec) bl() bool { return d.u8() != 0 }

func (d *dec) h32() (h [32]byte) {
	if len(d.b) < 32 {
		d.fail()
		return
	}
	copy(h[:], d.b)
	d.b = d.b[32:]
	return
}

// count reads a number of elements that each take at least min bytes: one that the
// rest could not hold is malformed (no huge allocation from a bad length).
func (d *dec) count(min int) int {
	n := d.uv()
	if n > uint64(len(d.b)/min) {
		d.fail()
		return 0
	}
	return int(n)
}

func (d *dec) bytes() []byte {
	n := d.uv()
	if n > uint64(len(d.b)) {
		d.fail()
		return nil
	}
	v := bytes.Clone(d.b[:n])
	d.b = d.b[n:]
	return v
}

func (d *dec) str() string {
	n := d.uv()
	if n > uint64(len(d.b)) {
		d.fail()
		return ""
	}
	v := string(d.b[:n])
	d.b = d.b[n:]
	return v
}

func (d *dec) rngs() []rng {
	n := d.count(2)
	if n == 0 {
		return nil
	}
	l := make([]rng, n)
	for i := range l {
		l[i] = rng{d.uv(), d.uv()}
	}
	return l
}

func (d *dec) u64s() []uint64 {
	n := d.count(1)
	if n == 0 {
		return nil
	}
	l := make([]uint64, n)
	for i := range l {
		l[i] = d.uv()
	}
	return l
}

func (d *dec) fsKey() fsKey { return fsKey{d.uv(), d.h32()} }

func putMap[V any](e *enc, m map[uint64]V, f func(*enc, V)) {
	e.uv(uint64(len(m)))
	for k, v := range m {
		e.uv(k)
		f(e, v)
	}
}

func getMap[V any](d *dec, f func(*dec) V) map[uint64]V {
	n := d.count(2)
	m := make(map[uint64]V, n)
	for i := 0; i < n && d.err == nil; i++ {
		k := d.uv()
		m[k] = f(d)
	}
	return m
}

func putBool(e *enc, v bool)     { e.bl(v) }
func getBool(d *dec) bool        { return d.bl() }
func putU64(e *enc, v uint64)    { e.uv(v) }
func getU64(d *dec) uint64       { return d.uv() }
func putBytes(e *enc, v []byte)  { e.bytes(v) }
func getBytes(d *dec) []byte     { return d.bytes() }
func putStr(e *enc, v string)    { e.str(v) }
func getStr(d *dec) string       { return d.str() }
func putEdge(e *enc, v edge)     { e.bl(v.tail0f); e.bl(v.head05) }
func getEdge(d *dec) edge        { return edge{d.bl(), d.bl()} }
func putSite(e *enc, v siteInfo) { e.uv(uint64(v.nr)); e.uv(v.entry) }
func getSite(d *dec) siteInfo    { return siteInfo{uint32(d.uv()), d.uv()} }

func putTextInfo(e *enc, v textInfo) {
	e.rngs(v.data)
	e.rngs(v.unsure)
	e.uv(uint64(len(v.tls)))
	for _, t := range v.tls {
		e.iv(t)
	}
	e.bl(v.walked)
	e.rngs(v.reach)
	e.bl(v.anon)
	e.u64s(v.starts)
	e.u64s(v.entries)
	e.bl(v.fdes)
	e.bl(v.nosect)
}

func getTextInfo(d *dec) (v textInfo) {
	v.data = d.rngs()
	v.unsure = d.rngs()
	if n := d.count(1); n > 0 {
		v.tls = make([]int64, n)
		for i := range v.tls {
			v.tls[i] = d.iv()
		}
	}
	v.walked = d.bl()
	v.reach = d.rngs()
	v.anon = d.bl()
	v.starts = d.u64s()
	v.entries = d.u64s()
	v.fdes = d.bl()
	v.nosect = d.bl()
	return
}

func putFSVeneer(e *enc, v *fsVeneer) {
	if v == nil {
		e.u8(0)
		return
	}
	e.u8(1)
	e.bytes(v.code)
	e.uv(uint64(len(v.bnd)))
	for _, b := range v.bnd {
		e.uv(uint64(b.v))
		e.uv(uint64(b.o))
		e.bl(b.roll)
	}
	e.iv(int64(v.r1))
	e.iv(int64(v.r2))
	e.bl(v.two)
	e.uv(uint64(v.saved))
	e.uv(uint64(v.restore))
	e.uv(uint64(v.rlen))
	e.uv(uint64(v.fsO))
	e.uv(uint64(v.afterO))
	e.uv(uint64(v.winLen))
	e.uv(uint64(len(v.abs)))
	for _, a := range v.abs {
		e.uv(uint64(a))
	}
	e.uv(uint64(v.takenV))
	e.iv(v.takenO)
	e.u8(v.branch)
	e.uv(uint64(v.jmpAt))
	e.bl(v.gsTramp)
	e.iv(int64(v.gsOff))
}

func getFSVeneer(d *dec) *fsVeneer {
	if d.u8() == 0 {
		return nil
	}
	v := &fsVeneer{code: d.bytes()}
	if n := d.count(3); n > 0 {
		v.bnd = make([]fsBound, n)
		for i := range v.bnd {
			v.bnd[i] = fsBound{uint32(d.uv()), uint32(d.uv()), d.bl()}
		}
	}
	v.r1 = int(d.iv())
	v.r2 = int(d.iv())
	v.two = d.bl()
	v.saved, v.restore, v.rlen = uint32(d.uv()), uint32(d.uv()), uint32(d.uv())
	v.fsO, v.afterO, v.winLen = uint32(d.uv()), uint32(d.uv()), uint32(d.uv())
	if n := d.count(1); n > 0 {
		v.abs = make([]uint32, n)
		for i := range v.abs {
			v.abs[i] = uint32(d.uv())
		}
	}
	v.takenV = uint32(d.uv())
	v.takenO = d.iv()
	v.branch = d.u8()
	v.jmpAt = uint32(d.uv())
	v.gsTramp = d.bl()
	v.gsOff = int32(d.iv())
	return v
}

// encodeMeta returns the body of e without the bytes of its sections (and with the
// digest of the original bytes left zero), or nil if the entry cannot be stored (a
// relocated view: only a copy made at a hit has one, and it is not stored).
func encodeMeta(e *textEntry) []byte {
	s := e.after
	for _, t := range s.texts {
		if t.fix != nil || t.delta != 0 {
			return nil
		}
	}
	w := &enc{b: make([]byte, diskMetaHead, 4096)}
	w.b[0] = diskCodecVersion
	w.uv(uint64(e.n))
	w.h32(e.histAfter)
	w.uv(e.bases[0])
	w.uv(e.bases[1])
	w.uv(uint64(e.size - len(e.orig))) // (the delta's share: orig is replaced by the digest)
	w.uv(e.serial.nonce)
	w.uv(e.serial.ctr)

	w.uv(uint64(s.nsites))
	for _, v := range [...]uint64{s.vcur, s.fcur, s.ftop, s.gcur, s.gcommit} {
		w.uv(v)
	}
	w.uv(uint64(s.pins.n4))
	w.uv(uint64(s.pins.n5))
	w.uv(uint64(s.pins.n45))
	putMap(w, s.siteCache, putSite)
	putMap(w, s.restartAt, putU64)
	putMap(w, s.ud2Sites, putBool)
	putMap(w, s.tailExact, putBool)
	w.uv(uint64(len(s.fsCache)))
	for k, v := range s.fsCache {
		w.fsKey(k)
		w.uv(v)
	}
	w.uv(uint64(len(s.fsVen)))
	for _, vi := range s.fsVen {
		w.uv(vi.lo)
		w.uv(vi.hi)
		w.uv(vi.w0)
		w.uv(vi.jlen)
		putFSVeneer(w, vi.v)
	}
	putMap(w, s.fsUD2, putBytes)
	putMap(w, s.fsSplit, putBytes)
	putMap(w, s.tails, putBytes)
	putMap(w, s.heads, putBytes)
	putMap(w, s.textData, putTextInfo)
	putMap(w, s.fsWhy, putStr)
	putMap(w, s.edges, putEdge)
	for m := range nMaps {
		w.u64s(s.gone[m])
	}
	w.uv(uint64(len(s.goneFS)))
	for _, k := range s.goneFS {
		w.fsKey(k)
	}
	w.uv(uint64(len(s.area)))
	for _, a := range s.area {
		w.uv(a.addr)
		w.bytes(a.b)
	}
	w.uv(uint64(len(s.texts)))
	for _, t := range s.texts {
		w.uv(t.lo)
		w.uv(t.hi)
		w.uv(t.off)
		w.uv(t.size)
	}
	w.uv(uint64(len(s.absAt)))
	for _, a := range s.absAt {
		w.uv(a.at)
		w.uv(uint64(a.region))
	}
	w.uv(uint64(len(s.relAt)))
	for _, r := range s.relAt {
		w.uv(r.at)
		w.uv(r.target)
	}
	w.uv(uint64(len(s.shared)))
	for _, sh := range s.shared {
		w.uv(sh.w0)
		w.uv(sh.va)
		w.uv(sh.vlen)
		w.uv(sh.post)
		w.uv(sh.slot)
		w.bytes(sh.window)
	}
	w.u64s(s.goneRel)
	w.u64s(s.goneShared)
	w.bl(s.inPlace)
	return w.b
}

// sectionBytes returns the total size of the sections of the delta.
func (s *patchSnap) sectionBytes() (n uint64) {
	for _, t := range s.texts {
		n += t.size
	}
	return
}

// decodeEntry makes the entry of a body (the key is the caller's to set). It creates
// the sections, finds the shared veneers in reg (nil: not looked for) and holds them;
// the entry is complete or nothing is left behind. why names the failure.
func decodeEntry(body []byte, reg *veneerRegistry) (e *textEntry, why string) {
	e, total, rest, why := parseMeta(body)
	if e == nil {
		return nil, why
	}
	if uint64(len(rest)) != total {
		return nil, "parse"
	}
	s := e.after
	for i := range s.texts {
		t := &s.texts[i]
		h, err := createSection(rest[:t.size])
		if err != nil {
			e.closeSections(i)
			return nil, "section"
		}
		t.sec, t.id = h, privIDs.Add(1)
		rest = rest[t.size:]
	}
	if why := e.holdVeneers(reg); why != "" {
		e.closeSections(len(s.texts))
		return nil, why
	}
	return e, ""
}

// closeSections closes the handles of the first n sections.
func (e *textEntry) closeSections(n int) {
	for _, u := range e.after.texts[:n] {
		pCloseHandle.Call(u.sec)
	}
}

// holdVeneers finds the shared veneers of the entry in reg (nil: not looked for) and
// holds them; why is "veneer" if one is not there as the entry has it.
func (e *textEntry) holdVeneers(reg *veneerRegistry) string {
	s := e.after
	s.veneers = reg
	if reg == nil {
		return ""
	}
	for i := range s.shared {
		sh := &s.shared[i]
		if sh.v = reg.find(sh.w0, sh.window, sh.va, sh.vlen); sh.v == nil {
			return "veneer"
		}
	}
	reg.holdSnap(s.shared)
	return ""
}

// parseMeta parses a body up to its sections: no section exists and no veneer is
// held. total is the size of the sections and rest what follows the meta in body.
func parseMeta(body []byte) (e *textEntry, total uint64, rest []byte, why string) {
	if len(body) < diskMetaHead || body[0] != diskCodecVersion {
		return nil, 0, nil, "parse"
	}
	d := &dec{b: body[diskMetaHead:]}
	e = &textEntry{fromDisk: true}
	copy(e.sum[:], body[diskSumOff:diskMetaHead])
	e.n = int(d.uv())
	e.histAfter = d.h32()
	e.bases = [2]uint64{d.uv(), d.uv()}
	e.size = int(d.uv())
	e.serial = serial{d.uv(), d.uv()}
	s := &patchSnap{}
	e.after = s
	s.nsites = int(d.uv())
	s.vcur, s.fcur, s.ftop, s.gcur, s.gcommit = d.uv(), d.uv(), d.uv(), d.uv(), d.uv()
	s.pins = fsPins{int(d.uv()), int(d.uv()), int(d.uv())}
	s.siteCache = getMap(d, getSite)
	s.restartAt = getMap(d, getU64)
	s.ud2Sites = getMap(d, getBool)
	s.tailExact = getMap(d, getBool)
	n := d.count(33)
	s.fsCache = make(map[fsKey]uint64, n)
	for i := 0; i < n && d.err == nil; i++ {
		k := d.fsKey()
		s.fsCache[k] = d.uv()
	}
	if n := d.count(5); n > 0 {
		s.fsVen = make([]*fsVenInfo, n)
		for i := range s.fsVen {
			s.fsVen[i] = &fsVenInfo{lo: d.uv(), hi: d.uv(), w0: d.uv(), jlen: d.uv(), v: getFSVeneer(d)}
		}
	}
	s.fsUD2 = getMap(d, getBytes)
	s.fsSplit = getMap(d, getBytes)
	s.tails = getMap(d, getBytes)
	s.heads = getMap(d, getBytes)
	s.textData = getMap(d, getTextInfo)
	s.fsWhy = getMap(d, getStr)
	s.edges = getMap(d, getEdge)
	for m := range nMaps {
		s.gone[m] = d.u64s()
	}
	if n := d.count(33); n > 0 {
		s.goneFS = make([]fsKey, n)
		for i := range s.goneFS {
			s.goneFS[i] = d.fsKey()
		}
	}
	if n := d.count(2); n > 0 {
		s.area = make([]areaPiece, n)
		for i := range s.area {
			s.area[i] = areaPiece{d.uv(), d.bytes()}
		}
	}
	if n := d.count(4); n > 0 {
		s.texts = make([]textView, n)
		for i := range s.texts {
			t := textView{lo: d.uv(), hi: d.uv(), off: d.uv(), size: d.uv()}
			if t.lo >= t.hi || t.size == 0 || t.off+(t.hi-t.lo) > t.size || t.off+(t.hi-t.lo) < t.off || total+t.size < total {
				d.fail()
			}
			total += t.size
			s.texts[i] = t
		}
	}
	if n := d.count(2); n > 0 {
		s.absAt = make([]absRec, n)
		for i := range s.absAt {
			s.absAt[i] = absRec{d.uv(), int(d.uv())}
		}
	}
	if n := d.count(2); n > 0 {
		s.relAt = make([]relRec, n)
		for i := range s.relAt {
			s.relAt[i] = relRec{d.uv(), d.uv()}
		}
	}
	if n := d.count(6); n > 0 {
		s.shared = make([]sharedRec, n)
		for i := range s.shared {
			s.shared[i] = sharedRec{w0: d.uv(), va: d.uv(), vlen: d.uv(), post: d.uv(), slot: d.uv(), window: d.bytes()}
		}
	}
	s.goneRel = d.u64s()
	s.goneShared = d.u64s()
	s.inPlace = d.bl()
	if d.err != nil {
		return nil, 0, nil, "parse"
	}
	for _, a := range s.absAt {
		if a.region < 0 || a.region > 1 {
			return nil, 0, nil, "parse"
		}
	}
	for _, sh := range s.shared {
		if sh.vlen == 0 || sh.post < sh.va || sh.post+8 > sh.va+sh.vlen {
			return nil, 0, nil, "parse"
		}
	}
	return e, total, d.b, ""
}

// bodyHash computes bodyDigest of a body of known length from pieces of it.
type bodyHash struct {
	big   bool
	flat  hash.Hash
	chunk hash.Hash
	outer hash.Hash
	fill  int
	total uint64
}

func newBodyHash(total uint64) *bodyHash {
	if total < textChunk {
		return &bodyHash{flat: sha256.New(), total: total}
	}
	return &bodyHash{big: true, chunk: sha256.New(), outer: sha256.New(), total: total}
}

func (h *bodyHash) Write(p []byte) {
	if !h.big {
		h.flat.Write(p)
		return
	}
	for len(p) > 0 {
		k := min(len(p), textChunk-h.fill)
		h.chunk.Write(p[:k])
		h.fill += k
		p = p[k:]
		if h.fill == textChunk {
			h.endChunk()
		}
	}
}

func (h *bodyHash) endChunk() {
	var sum [32]byte
	h.outer.Write(h.chunk.Sum(sum[:0]))
	h.chunk.Reset()
	h.fill = 0
}

// Sum is the digest once all of the body was written (as bodyDigest, chunkedSum for a large one).
func (h *bodyHash) Sum() (out [32]byte) {
	if !h.big {
		h.flat.Sum(out[:0])
		return
	}
	if h.fill > 0 {
		h.endChunk()
	}
	var l [8]byte
	binary.LittleEndian.PutUint64(l[:], h.total)
	h.outer.Write(l[:])
	h.outer.Sum(out[:0])
	return
}

// bodyDigest is the digest of a body that the MAC covers: the chunked SHA-256 of ADR
// 0066 for a large one.
func bodyDigest(b []byte) [32]byte {
	if len(b) >= textChunk {
		return chunkedSum(b)
	}
	return sha256.Sum256(b)
}
