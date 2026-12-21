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
	"testing"
	"time"

	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

// TestTextCache: the text of TestSeamRedecode's first case, mapped upper piece first in
// several address spaces of one platform. The first patches it itself (and keeps what
// the patch changed), the later ones take the cached patch, including the reseam
// the lower piece makes in the upper one. Every address space must run the syscalls,
// and a cached section patched in place (reseam) must be copied first: a space that
// maps only the upper piece gets it as it was before the reseam.
func TestTextCache(t *testing.T) {
	pad := func(head, tail []byte) []byte {
		b := make([]byte, pageSz)
		for i := range b {
			b[i] = 0x90
		}
		copy(b, head)
		copy(b[pageSz-len(tail):], tail)
		return b
	}
	h := newHarness(t)
	lo := h.pages(pad([]byte{0xb8, 40, 0, 0, 0}, []byte{0x48, 0x8d, 0x1d}), 1)
	hi := h.pages(pad([]byte{0x81, 0xc0, 0x12, 0x34, 0x0f, 0x05, 0xb8, 0xf4, 1, 0, 0, 0x0f, 0x05}, nil), 1)
	run := func(mm *testMM) {
		t.Helper()
		cx := h.p.NewContext(pkgcontext.Background())
		defer cx.Release()
		ac := newAC(textBase, 0)
		for _, want := range []uint64{40, 500} {
			if nr := h.syscall(cx, mm, ac); nr != want {
				t.Fatalf("syscall %d, want %d", nr, want)
			}
		}
	}
	upper := func(mm *testMM) []byte {
		t.Helper()
		b, ok := mm.as.(*addressSpace).readStub(textBase+pageSz, 16)
		if !ok {
			t.Fatalf("cannot read the upper piece")
		}
		return b
	}
	var mms []*testMM
	for i := 0; i < 4; i++ {
		mm := h.newMM()
		h.mapAt(mm, textBase+pageSz, hi, rx)
		h.mapAt(mm, textBase, lo, rx)
		run(mm)
		mms = append(mms, mm)
	}
	if n := h.p.texts.hits.Load(); n < 4 {
		t.Fatalf("%d patches taken from the cache, want at least 4 (2 pieces in each of the last 2 spaces)", n)
	}
	for _, mm := range mms {
		run(mm) // still right after the others
	}
	// The upper piece alone: the bytes before the reseam, not those of mms[3].
	only := h.newMM()
	h.mapAt(only, textBase+pageSz, hi, rx)
	before, after := upper(only), upper(mms[3])
	if bytes.Equal(before, after) {
		t.Fatalf("the upper piece reads the same before and after the reseam (% x): the reseam did not happen or wrote into the shared section", before)
	}
	if b := upper(mms[0]); !bytes.Equal(b, after) {
		t.Fatalf("the space that patched itself has % x, the one with the cached patch % x", b, after)
	}
}

// TestTextCacheBytes: a program of n texts, mapped in two address spaces (the
// second keeps a state after each text), costs the cache about its bytes once per
// text and once per section. Every state holds all sections of its address space
// so far; counting them in each state made the cost grow with n*n and emptied the
// cache about once per container start (docs/results/3g-patch-cache.md).
func TestTextCacheBytes(t *testing.T) {
	const n = 16
	h := newHarness(t)
	var frs []memmap.FileRange
	for i := 0; i < n; i++ {
		b := make([]byte, pageSz)
		for j := range b {
			b[j] = 0x90
		}
		copy(b, []byte{0xb8, byte(i), 0, 0, 0, 0x0f, 0x05})
		frs = append(frs, h.pages(b, 1))
	}
	for k := 0; k < 2; k++ {
		mm := h.newMM()
		for i, fr := range frs {
			h.mapAt(mm, textBase+uint64(2*i)*pageSz, fr, rx)
		}
	}
	c := &h.p.texts
	c.mu.Lock()
	got := c.bytes
	c.mu.Unlock()
	// The original bytes and the section of each text, the stub area and the maps:
	// at least the first two of them, which every entry holds (a section counted
	// nowhere would let the cache outgrow its bound).
	if limit := 4 * n * pageSz; got > limit || got < 2*n*pageSz {
		t.Fatalf("the cache counts %d bytes for %d texts of a page, want %d to %d", got, n, 2*n*pageSz, limit)
	}
	// After a reset the entries made again count their sections again.
	c.mu.Lock()
	c.bound, c.fixed = 0, true
	c.mu.Unlock()
	mm := h.newMM()
	for i := 0; i < n; i++ {
		b := make([]byte, pageSz)
		for j := range b {
			b[j] = 0x90
		}
		copy(b, []byte{0xb8, byte(100 + i), 0, 0, 0, 0x0f, 0x05}) // (other bytes: patched, stored)
		h.mapAt(mm, textBase+uint64(2*i)*pageSz, h.pages(b, 1), rx)
	}
	c.mu.Lock()
	got, resets := c.bytes, c.resets
	c.mu.Unlock()
	if resets == 0 || got < 2*pageSz {
		t.Fatalf("after %d resets the cache counts %d bytes for its last entry, want at least %d", resets, got, 2*pageSz)
	}
}

// The tests of the adaptive bound (ADR 0066) use pieces of 1 MiB (the size from
// which a grown cache keeps a digest) and a start bound of 512 KiB: two of them
// exceed it, and one alone is more than it.
const (
	testBound = 512 << 10
	bigSize   = 1 << 20
)

// textTest sets the start bound of h's cache, with plenty of available memory and
// the timing knobs restored at the end.
func textTest(t *testing.T, h *harness, bound int, fixed bool) *textCache {
	t.Helper()
	idle, every, avail, low := textIdle, textCheckEvery, textTestAvailMB, textTestCommitLow
	t.Cleanup(func() { textIdle, textCheckEvery, textTestAvailMB, textTestCommitLow = idle, every, avail, low })
	textTestAvailMB, textTestCommitLow = 1<<20, 0
	c := &h.p.texts
	c.mu.Lock()
	c.initLocked()
	c.bound, c.base, c.fixed = bound, bound, fixed
	c.mu.Unlock()
	return c
}

// bigBytes makes a text of bigSize bytes, other bytes for each i, with the byte at
// change (if >= 0) altered.
func bigBytes(i, change int) []byte {
	b := bytes.Repeat([]byte{0x90}, bigSize)
	copy(b, []byte{0xb8, byte(i), byte(i >> 8), 0, 0, 0x0f, 0x05})
	if change >= 0 {
		b[change]++
	}
	return b
}

func bigPiece(h *harness, i int) memmap.FileRange {
	return h.pages(bigBytes(i, -1), bigSize/pageSz)
}

// store maps fr in a new address space (a patch, or a hit of the cache).
func (h *harness) store(fr memmap.FileRange) {
	h.t.Helper()
	h.mapAt(h.newMM(), textBase, fr, rx)
}

func (c *textCache) state() (bound, resets int, digest bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bound, c.resets, c.digest.Load()
}

// thrash stores two distinct texts of bigSize: the second makes the first wipe.
func thrash(h *harness) {
	h.store(bigPiece(h, 0))
	h.store(bigPiece(h, 1))
}

func TestTextCacheGrows(t *testing.T) {
	h := newHarness(t)
	c := textTest(t, h, testBound, false)
	h.store(bigPiece(h, 0))
	c.mu.Lock()
	want := max((c.bytes-bigSize)/4*5, testBound/2*3) // (the entry holds a digest once grown: its size without the bytes, 1.25 times; at least 1.5 times the bound)
	c.mu.Unlock()
	h.store(bigPiece(h, 1))
	if bound, resets, digest := c.state(); bound != want || resets != 1 || !digest {
		t.Fatalf("after a wipe: bound %d, %d wipes, digest mode %v; want %d, 1, true", bound, resets, digest, want)
	}
	// The same content again: taken from the cache, no wipe.
	hits := h.p.texts.hits.Load()
	h.store(bigPiece(h, 1))
	if bound, resets, _ := c.state(); bound != want || resets != 1 || c.hits.Load() != hits+1 {
		t.Fatalf("second round: bound %d, %d wipes, %d hits (was %d); want one more hit and no wipe", bound, resets, c.hits.Load(), hits)
	}
}

func TestTextCacheNoGrowthOnRepeatedContent(t *testing.T) {
	h := newHarness(t)
	c := textTest(t, h, 64<<10, false) // (the filler and one page count once: about 16 KiB of distinct content)
	page := make([]byte, pageSz)
	for i := range page {
		page[i] = 0x90
	}
	copy(page, []byte{0xb8, 7, 0, 0, 0, 0x0f, 0x05})
	fr := h.pages(page, 1)
	// A filler (a hit after the first round) keeps the history; the same page at
	// another range is a new key each time: the same bytes under new histories.
	filler := h.pages(append([]byte{0xb8, 9, 0, 0, 0, 0x0f, 0x05}, bytes.Repeat([]byte{0x90}, pageSz-7)...), 1)
	for r := 0; r < 12; r++ {
		mm := h.newMM()
		h.mapAt(mm, textBase, filler, rx)
		h.mapAt(mm, textBase+uint64(2+2*r)*pageSz, fr, rx)
	}
	if bound, resets, digest := c.state(); resets == 0 || bound != 64<<10 || digest {
		t.Fatalf("repeated content: bound %d, %d wipes, digest mode %v; want 65536, some wipes, false", bound, resets, digest)
	}
}

// An idle shrink keeps the last grown bound as a hint: the next thrash grows to it
// in one step. A shrink in low memory forgets it.
func TestTextCacheRegrowthHint(t *testing.T) {
	h := newHarness(t)
	c := textTest(t, h, testBound, false)
	thrash(h)
	grown, _, _ := c.state()
	c.mu.Lock()
	hint := c.hint
	c.shrinkLocked("idle")
	kept := c.hint
	c.hint = 2 * grown // (as if a bigger program had grown it before)
	c.mu.Unlock()
	if hint != grown || kept != grown {
		t.Fatalf("hint %d, %d after an idle shrink; want the grown bound %d", hint, kept, grown)
	}
	if !c.digest.Load() {
		t.Fatalf("digest mode off after an idle shrink with a hint; want on")
	}
	_, wipes, _ := c.state()
	h.store(bigPiece(h, 2))
	h.store(bigPiece(h, 3))
	if bound, w, digest := c.state(); bound != 2*grown || !digest || w != wipes {
		t.Fatalf("regrowth: bound %d, digest mode %v, %d wipes (was %d); want the hint %d, true, no wipe", bound, digest, w, wipes, 2*grown)
	}
	textTestAvailMB = 1
	h.store(bigPiece(h, 4))
	c.mu.Lock()
	hint = c.hint
	c.mu.Unlock()
	if bound, _, _ := c.state(); bound != testBound || hint != 0 {
		t.Fatalf("after a shrink in low memory: bound %d, hint %d; want %d, 0", bound, hint, testBound)
	}
}

func TestTextCacheOverride(t *testing.T) {
	h := newHarness(t)
	c := textTest(t, h, testBound, true)
	thrash(h)
	if bound, resets, digest := c.state(); bound != testBound || resets != 1 || digest {
		t.Fatalf("fixed bound: bound %d, %d wipes, digest mode %v; want %d, 1, false", bound, resets, digest, testBound)
	}
}

func TestTextCacheLowMemory(t *testing.T) {
	// Low available memory: no growth.
	h := newHarness(t)
	c := textTest(t, h, testBound, false)
	textTestAvailMB = 1
	thrash(h)
	if bound, resets, digest := c.state(); bound != testBound || resets != 1 || digest {
		t.Fatalf("low memory: bound %d, %d wipes, digest mode %v; want %d, 1, false", bound, resets, digest, testBound)
	}
	// A grown cache shrinks at its next store when memory runs low.
	h = newHarness(t)
	c = textTest(t, h, testBound, false)
	thrash(h)
	if bound, _, _ := c.state(); bound <= testBound {
		t.Fatalf("no growth to shrink from (bound %d)", bound)
	}
	textTestAvailMB = 1
	h.store(bigPiece(h, 2))
	if bound, _, digest := c.state(); bound != testBound || digest {
		t.Fatalf("after a store in low memory: bound %d, digest mode %v; want %d, false", bound, digest, testBound)
	}
}

// Short of host commit the cache holds at most textLowCommitBytes: a store past it
// wipes the cache, and the bound does not grow.
func TestTextCacheLowCommit(t *testing.T) {
	h := newHarness(t)
	c := textTest(t, h, 64*bigSize, false)
	lim := textLowCommitBytes
	t.Cleanup(func() { textLowCommitBytes = lim })
	textLowCommitBytes = bigSize / 2
	textTestCommitLow = 1
	h.store(bigPiece(h, 0)) // (empty before: no wipe)
	h.store(bigPiece(h, 1)) // over the low-commit bytes: wiped first
	c.mu.Lock()
	wipes, n := c.lowWipe, 0
	for _, es := range c.m {
		n += len(es)
	}
	c.mu.Unlock()
	if bound, _, _ := c.state(); wipes != 1 || n != 1 || bound != 64*bigSize {
		t.Fatalf("low commit: %d wipes, %d entries, bound %d; want 1, 1, %d", wipes, n, bound, 64*bigSize)
	}
	textTestCommitLow = 0
	h.store(bigPiece(h, 2))
	c.mu.Lock()
	wipes = c.lowWipe
	c.mu.Unlock()
	if wipes != 1 {
		t.Fatalf("with headroom again: %d low-commit wipes; want still 1", wipes)
	}
}

func TestTextCacheIdle(t *testing.T) {
	h := newHarness(t)
	c := textTest(t, h, testBound, false)
	textIdle, textCheckEvery = 300*time.Millisecond, 50*time.Millisecond
	thrash(h)
	if bound, _, _ := c.state(); bound <= testBound {
		t.Fatalf("no growth to shrink from (bound %d)", bound)
	}
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if bound, _, _ := c.state(); bound == testBound {
			c.mu.Lock()
			held := c.bytes
			c.mu.Unlock()
			// (large entries stay digests after an idle shrink: the hint's program comes back)
			if !c.digest.Load() || held != 0 {
				t.Fatalf("shrunk with digest mode %v, %d bytes held; want on, 0", c.digest.Load(), held)
			}
			return
		}
	}
	t.Fatalf("the grown cache did not shrink after the idle period")
}

func TestTextCacheDigest(t *testing.T) {
	h := newHarness(t)
	c := textTest(t, h, testBound, false)
	thrash(h) // (digest mode on; the entry of the second text kept its bytes)
	h.store(bigPiece(h, 2))
	want := chunkedSum(bigBytes(2, -1))
	kept, digested := 0, 0
	c.mu.Lock()
	for _, es := range c.m {
		for _, e := range es {
			if e.orig != nil {
				kept++
			} else if e.n == bigSize && e.sum == want {
				digested++
			}
		}
	}
	c.mu.Unlock()
	if digested != 1 {
		t.Fatalf("%d digested entries of the third text (and %d with bytes), want 1", digested, kept)
	}
	// The same bytes hit, one changed byte does not.
	hits := c.hits.Load()
	h.store(bigPiece(h, 2))
	if n := c.hits.Load(); n != hits+1 {
		t.Fatalf("the same bytes: %d hits, want %d", n, hits+1)
	}
	h.store(h.pages(bigBytes(2, bigSize/2), bigSize/pageSz))
	if n := c.hits.Load(); n != hits+1 {
		t.Fatalf("one byte changed: %d hits, want %d (a miss)", n, hits+1)
	}
}

func TestTextCacheChunkedSum(t *testing.T) {
	b := make([]byte, 2*textChunk+12345)
	for i := range b {
		b[i] = byte(i * 7)
	}
	var want [32]byte
	h := sha256.New()
	for lo := 0; lo < len(b); lo += textChunk {
		s := sha256.Sum256(b[lo:min(len(b), lo+textChunk)])
		h.Write(s[:])
	}
	var l [8]byte
	binary.LittleEndian.PutUint64(l[:], uint64(len(b)))
	h.Write(l[:])
	h.Sum(want[:0])
	if got := chunkedSum(b); got != want {
		t.Fatalf("chunkedSum = %x, want %x", got, want)
	}
	b[textChunk+5]++
	if got := chunkedSum(b); got == want {
		t.Fatalf("one changed byte leaves the digest unchanged")
	}
}

// TestTextCacheDigestMemo (ADR 0066): the digest of a piece of a source (content ID,
// generation, offset, length) is computed once. A hit is told by the bytes: the
// second call is given other bytes and still returns the first digest, so it did not
// hash them.
func TestTextCacheDigestMemo(t *testing.T) {
	var c textCache
	a := bytes.Repeat([]byte{1}, 2<<20)
	b := bytes.Repeat([]byte{2}, 2<<20)
	da, db := chunkedSum(a), chunkedSum(b)
	gen, ok := uint64(2<<32), true
	src := func(off uint64) *textSrc {
		g, o := gen, ok // (read before the content, as mapFile does)
		return &textSrc{id: 7, off: off, gen: func() (uint64, bool) { return gen, ok }, g1: g, ok1: o, stable: o}
	}
	sum := func(s *textSrc, content []byte) [32]byte {
		l := lazySum{src: s, c: &c}
		return l.of(content)
	}
	size := func() int { c.memo.mu.Lock(); defer c.memo.mu.Unlock(); return len(c.memo.m) }

	if got := sum(src(0), a); got != da {
		t.Fatalf("first digest is not the chunked sum")
	}
	if size() != 1 {
		t.Fatalf("%d memo entries after a miss, want 1", size())
	}
	if got := sum(src(0), b); got != da {
		t.Errorf("same source and generation hashed again (digest of the new bytes)")
	}
	if got := sum(src(1<<20), b); got != db {
		t.Errorf("another offset took the memo")
	}
	n := size()
	gen += 2 << 32
	if got := sum(src(0), b); got != db {
		t.Errorf("a changed generation took the memo")
	}
	// A generation that changes while the bytes are hashed is not stored.
	s := src(2 << 20)
	s.gen = func() (uint64, bool) { return s.g1 + 1<<32, true }
	if got := sum(s, a); got != da {
		t.Errorf("refused digest is wrong")
	}
	// A generation that changed between g1 and the read of the bytes: no hit, the
	// bytes are hashed (the memo holds db for this key, from the changed generation).
	s = src(0)
	s.stable = false
	if got := sum(s, a); got != da {
		t.Errorf("a source that changed while its bytes were read took the memo")
	}
	// Not ok: computed, never looked up or stored.
	ok = false
	if got := sum(src(0), a); got != da {
		t.Errorf("not ok: digest is wrong (the memo was used)")
	}
	ok = true
	if size() != n+1 { // (the entry of the changed generation)
		t.Errorf("%d memo entries, want %d", size(), n+1)
	}
	if got := sum(src(2<<20), b); got != db {
		t.Errorf("the refused digest was stored")
	}
	// The cache's wipe empties it.
	c.mu.Lock()
	c.dropLocked()
	c.mu.Unlock()
	if size() != 0 {
		t.Errorf("%d memo entries after a wipe, want 0", size())
	}
}
