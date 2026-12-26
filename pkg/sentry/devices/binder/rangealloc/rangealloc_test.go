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

package rangealloc

import (
	"errors"
	"math/rand"
	"testing"
)

// checkInvariants verifies the allocator's internal structure: ranges cover
// [0, size) without gaps, no two free ranges are adjacent, and freeTree holds
// exactly the free ranges.
func checkInvariants[T any](t *testing.T, a *Allocator[T]) {
	t.Helper()
	var next uint64
	prevFree := false
	nfree := 0
	a.tree.Ascend(func(d *desc[T]) bool {
		if d.offset != next {
			t.Fatalf("range at %d, want %d (gap or overlap)", d.offset, next)
		}
		if d.size == 0 {
			t.Fatalf("empty range at %d", d.offset)
		}
		if d.state == free {
			if prevFree {
				t.Fatalf("adjacent free ranges at %d", d.offset)
			}
			if _, ok := a.freeTree.Get(freeKey{d.size, d.offset}); !ok {
				t.Fatalf("free range %d+%d missing from freeTree", d.offset, d.size)
			}
			nfree++
		}
		prevFree = d.state == free
		next = d.offset + d.size
		return true
	})
	if next != a.size {
		t.Fatalf("ranges end at %d, want %d", next, a.size)
	}
	if a.freeTree.Len() != nfree {
		t.Fatalf("freeTree has %d entries, want %d", a.freeTree.Len(), nfree)
	}
}

func mustReserve[T any](t *testing.T, a *Allocator[T], size uint64) uint64 {
	t.Helper()
	r, err := a.ReserveNew(ReserveArgs{Size: size})
	if err != nil {
		t.Fatalf("ReserveNew(%d): %v", size, err)
	}
	return r.Offset
}

func mustAbort[T any](t *testing.T, a *Allocator[T], offset uint64) FreedRange {
	t.Helper()
	fr, err := a.ReservationAbort(offset)
	if err != nil {
		t.Fatalf("ReservationAbort(%d): %v", offset, err)
	}
	return fr
}

// pagesOf returns the pages of fr, treating an inverted range as empty.
func pagesOf(fr FreedRange) []uint64 {
	var ps []uint64
	for p := fr.StartPage; p < fr.EndPage; p++ {
		ps = append(ps, p)
	}
	return ps
}

// Port of binder_alloc_kunit.c's exhaustive test: five buffers whose ends
// cover every page alignment relative to the previous one, sharing the first
// or the last pages of the mapping, freed in every order, twice. After each
// free, the pages reported as freed must have no other live buffer, and at the
// end every page the buffers touched must have been reported exactly once.
const (
	kunitBufferNum     = 5
	kunitBufferMinSize = PageSize / 8
	kunitMmapSize      = 128 << 10
)

func TestExhaustiveAllocFree(t *testing.T) {
	var runs int
	var endOffset [kunitBufferNum]uint64
	var gen func(index int)
	gen = func(index int) {
		if index == kunitBufferNum {
			var front, back [kunitBufferNum]uint64
			var offset uint64
			for i := 0; i < kunitBufferNum; i++ {
				last := offset
				offset = endOffset[i]
				front[i] = offset - last
				back[kunitBufferNum-i-1] = front[i]
			}
			back[0] += kunitMmapSize - endOffset[kunitBufferNum-1]
			runs += permuteFrees(t, front[:], endOffset[kunitBufferNum-1])
			runs += permuteFrees(t, back[:], kunitMmapSize)
			return
		}
		var prev uint64
		if index > 0 {
			prev = endOffset[index-1]
		}
		end := prev
		for align := 0; align < 5; align++ {
			if align%2 == 1 {
				end = (end + PageSize - 1) &^ (PageSize - 1)
			} else {
				end += kunitBufferMinSize
			}
			endOffset[index] = end
			gen(index + 1)
		}
	}
	gen(0)
	if want := 3125 * 2 * 120; runs != want {
		t.Fatalf("ran %d cases, want %d", runs, want)
	}
}

// permuteFrees runs allocFree for every free order of the buffers. end is the
// end of the last buffer.
func permuteFrees(t *testing.T, sizes []uint64, end uint64) int {
	a := New[int](kunitMmapSize)
	seq := make([]int, kunitBufferNum)
	used := make([]bool, kunitBufferNum)
	runs := 0
	var rec func(index int)
	rec = func(index int) {
		if index == kunitBufferNum {
			runs++
			allocFree(t, a, sizes, seq, end)
			return
		}
		for i := 0; i < kunitBufferNum; i++ {
			if used[i] {
				continue
			}
			used[i] = true
			seq[index] = i
			rec(index + 1)
			used[i] = false
		}
	}
	rec(0)
	return runs
}

func allocFree(t *testing.T, a *Allocator[int], sizes []uint64, seq []int, end uint64) {
	t.Helper()
	npages := (end + PageSize - 1) / PageSize
	for round := 0; round < 2; round++ {
		offsets := make([]uint64, kunitBufferNum)
		var want uint64
		for i, sz := range sizes {
			r, err := a.ReserveNew(ReserveArgs{Size: sz})
			if err != nil || r.Offset != want {
				t.Fatalf("round %d: ReserveNew(%d) = %d, %v; want offset %d", round, sz, r.Offset, err, want)
			}
			offsets[i] = r.Offset
			want += sz
		}
		live := map[int]bool{0: true, 1: true, 2: true, 3: true, 4: true}
		reported := make([]int, npages+2)
		for _, idx := range seq {
			delete(live, idx)
			fr, err := a.ReservationAbort(offsets[idx])
			if err != nil {
				t.Fatalf("round %d: abort buffer %d: %v", round, idx, err)
			}
			for _, p := range pagesOf(fr) {
				if p >= uint64(len(reported)) {
					t.Fatalf("round %d seq %v: page %d reported, beyond the buffers", round, seq, p)
				}
				reported[p]++
				for other := range live {
					if offsets[other] < (p+1)*PageSize && offsets[other]+sizes[other] > p*PageSize {
						t.Fatalf("round %d seq %v: page %d reported freed while buffer %d uses it", round, seq, p, other)
					}
				}
			}
		}
		for p, n := range reported {
			if uint64(p) < npages && n != 1 || uint64(p) >= npages && n != 0 {
				t.Fatalf("round %d seq %v: page %d reported %d times (buffers cover %d pages)", round, seq, p, n, npages)
			}
		}
		if a.CountBuffers() != 0 || a.tree.Len() != 1 || a.freeTree.Len() != 1 {
			t.Fatalf("round %d seq %v: allocator not back to one free range (%d buffers, %d ranges)", round, seq, a.CountBuffers(), a.tree.Len())
		}
	}
}

func TestBestFit(t *testing.T) {
	const P = PageSize
	a := New[int](10 * P)
	// A 1P@0, B 2P@1P, C 1P@3P, D 3P@4P, E 1P@7P, free tail 2P@8P.
	sizes := []uint64{P, 2 * P, P, 3 * P, P}
	var offs []uint64
	for _, s := range sizes {
		offs = append(offs, mustReserve(t, a, s))
	}
	mustAbort(t, a, offs[1])
	mustAbort(t, a, offs[3])
	checkInvariants(t, a)
	// Holes: 2P@1P, 3P@4P, 2P@8P. Smallest fit wins; equal sizes: lowest offset.
	for _, c := range []struct{ size, want uint64 }{
		{2 * P, 1 * P}, // the two 2P holes tie: lowest offset
		{2 * P, 8 * P}, // the 2P hole at the tail beats the 3P one
		{P, 4 * P},     // only the 3P hole is left; it is split
		{P, 5 * P},
		{P, 6 * P},
	} {
		if got := mustReserve(t, a, c.size); got != c.want {
			t.Fatalf("ReserveNew(%d) = %d, want %d", c.size, got, c.want)
		}
	}
	checkInvariants(t, a)
	if _, err := a.ReserveNew(ReserveArgs{Size: P}); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("ReserveNew on full allocator: %v, want ErrNoSpace", err)
	}
}

func TestNoFitDespiteFreeTotal(t *testing.T) {
	const P = PageSize
	a := New[int](6 * P)
	var offs []uint64
	for i := 0; i < 6; i++ {
		offs = append(offs, mustReserve(t, a, P))
	}
	for _, i := range []int{1, 3, 5} {
		mustAbort(t, a, offs[i])
	}
	// 3P free in three separate pieces.
	if _, err := a.ReserveNew(ReserveArgs{Size: 2 * P}); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("got %v, want ErrNoSpace", err)
	}
	if _, err := a.ReserveNew(ReserveArgs{Size: P}); err != nil {
		t.Fatal(err)
	}
}

func TestCoalesce(t *testing.T) {
	const P = PageSize
	a := New[int](8 * P)
	b := []uint64{mustReserve(t, a, P), mustReserve(t, a, P), mustReserve(t, a, P), mustReserve(t, a, P)}
	// Free the middle two: they merge into one 2P hole.
	mustAbort(t, a, b[2])
	mustAbort(t, a, b[1])
	checkInvariants(t, a)
	mid := mustReserve(t, a, 2*P) // best fit: the 2P hole, not the 4P tail
	if mid != P {
		t.Fatalf("merged hole: ReserveNew(2P) = %d, want %d", mid, P)
	}
	mustAbort(t, a, b[3]) // merges with the tail
	mustAbort(t, a, b[0])
	checkInvariants(t, a)
	if a.tree.Len() != 3 {
		t.Fatalf("%d ranges, want 3 (hole, buffer, hole)", a.tree.Len())
	}
	fr := mustAbort(t, a, mid) // merges with both holes
	checkInvariants(t, a)
	if a.tree.Len() != 1 || a.freeTree.Len() != 1 {
		t.Fatalf("everything freed but %d ranges remain", a.tree.Len())
	}
	if fr.StartPage != 1 || fr.EndPage != 3 {
		t.Fatalf("last free reported %+v, want pages [1, 3)", fr)
	}
}

func TestFreedRanges(t *testing.T) {
	// Three sub-page buffers in page 0 followed by a buffer that ends inside
	// page 2: the shared pages are reported only by the last user.
	a := New[int](8 * PageSize)
	x := mustReserve(t, a, 100)
	y := mustReserve(t, a, 100)
	z := mustReserve(t, a, 2*PageSize) // 200 .. 8392: pages 0..2
	if fr := mustAbort(t, a, y); len(pagesOf(fr)) != 0 {
		t.Fatalf("freeing y reported %+v", fr)
	}
	if fr := mustAbort(t, a, z); len(pagesOf(fr)) != 2 || fr.StartPage != 1 || fr.EndPage != 3 {
		// z spans 200..8392: page 1 interior, page 2 partial with a free tail,
		// page 0 shared with x (live) and the free y.
		t.Fatalf("freeing z reported %+v, want pages [1, 3)", fr)
	}
	if fr := mustAbort(t, a, x); fr.StartPage != 0 || fr.EndPage != 1 {
		t.Fatalf("freeing x reported %+v, want pages [0, 1)", fr)
	}
}

func TestOnewaySpace(t *testing.T) {
	const total = 40960
	a := New[int](total)
	if got := a.FreeOnewaySpace(); got != total/2 {
		t.Fatalf("FreeOnewaySpace = %d, want %d", got, total/2)
	}
	r, err := a.ReserveNew(ReserveArgs{Size: total / 2, IsOneway: true, PID: 1})
	if err != nil {
		t.Fatal(err)
	}
	if a.FreeOnewaySpace() != 0 {
		t.Fatalf("FreeOnewaySpace = %d, want 0", a.FreeOnewaySpace())
	}
	// More oneway data fails although the buffer has room; sync data fits.
	if _, err := a.ReserveNew(ReserveArgs{Size: 8, IsOneway: true, PID: 1}); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("oneway beyond half: %v, want ErrNoSpace", err)
	}
	if a.CountBuffers() != 1 {
		t.Fatalf("failed reservation left %d buffers", a.CountBuffers())
	}
	sync := mustReserve(t, a, total/2)
	if _, err := a.ReserveNew(ReserveArgs{Size: 8}); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("full: %v, want ErrNoSpace", err)
	}
	// Committing and taking the buffer back keeps the oneway space charged
	// until the abort.
	if err := a.ReservationCommit(r.Offset, 7); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := a.ReserveExisting(r.Offset); err != nil {
		t.Fatal(err)
	}
	if a.FreeOnewaySpace() != 0 {
		t.Fatalf("FreeOnewaySpace = %d after ReserveExisting, want 0", a.FreeOnewaySpace())
	}
	mustAbort(t, a, r.Offset)
	if a.FreeOnewaySpace() != total/2 {
		t.Fatalf("FreeOnewaySpace = %d after abort, want %d", a.FreeOnewaySpace(), total/2)
	}
	// Aborting a sync buffer does not touch the oneway space.
	mustAbort(t, a, sync)
	if a.FreeOnewaySpace() != total/2 {
		t.Fatalf("FreeOnewaySpace = %d, want %d", a.FreeOnewaySpace(), total/2)
	}
	checkInvariants(t, a)
}

func TestOnewaySpamDetection(t *testing.T) {
	const total = 1 << 20 // oneway space 512 KiB; detection below 104857 free
	oneway := func(a *Allocator[int], pid int32, size uint64) bool {
		t.Helper()
		r, err := a.ReserveNew(ReserveArgs{Size: size, IsOneway: true, PID: pid})
		if err != nil {
			t.Fatalf("pid %d size %d: %v", pid, size, err)
		}
		return r.OnewaySpamDetected
	}

	t.Run("share", func(t *testing.T) {
		a := New[int](total)
		if oneway(a, 1, 400000) { // 124288 oneway bytes left: not low yet
			t.Fatal("spam detected before the oneway space is low")
		}
		if !oneway(a, 1, 20000) { // 104288 left, pid 1 holds 420000 > total/4
			t.Fatal("spam not detected for the pid holding most of the space")
		}
		if oneway(a, 2, 8) { // low space, but pid 2 holds little
			t.Fatal("spam detected for an innocent pid")
		}
		// Sync buffers are never reported.
		r, err := a.ReserveNew(ReserveArgs{Size: 8, PID: 1})
		if err != nil || r.OnewaySpamDetected {
			t.Fatalf("sync buffer: %+v, %v", r, err)
		}
	})

	t.Run("count", func(t *testing.T) {
		a := New[int](total)
		for i := 0; i < 51; i++ {
			if oneway(a, 3, 4096) {
				t.Fatal("spam detected before the oneway space is low")
			}
		}
		if oneway(a, 4, 211000) { // 104392 left: low; pid 4 holds one buffer
			t.Fatal("spam detected for a single buffer of 211000 bytes")
		}
		if !oneway(a, 3, 4096) { // 52 buffers > 50
			t.Fatal("spam not detected for 52 buffers")
		}
	})

	t.Run("threshold", func(t *testing.T) {
		// Exactly total/4 bytes is not "more than" total/4.
		a := New[int](total)
		oneway(a, 5, total/4-16)
		oneway(a, 6, 150000)
		if oneway(a, 6, 7400) { // 104760 left: low; pid 6 holds 157400
			t.Fatal("spam detected for pid 6")
		}
		if oneway(a, 5, 16) { // pid 5 holds exactly total/4
			t.Fatal("spam detected at exactly total/4")
		}
		if !oneway(a, 5, 8) {
			t.Fatal("spam not detected above total/4")
		}
	})
}

func TestErrors(t *testing.T) {
	const P = PageSize
	a := New[string](4 * P)
	x := mustReserve(t, a, P) // reserved
	y := mustReserve(t, a, P) // allocated
	if err := a.ReservationCommit(y, "y"); err != nil {
		t.Fatal(err)
	}
	// 2P..4P free.

	if _, err := a.ReserveNew(ReserveArgs{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("zero size: %v, want ErrInvalid", err)
	}
	if _, err := a.ReserveNew(ReserveArgs{Size: 3 * P}); !errors.Is(err, ErrNoSpace) {
		t.Errorf("too large: %v, want ErrNoSpace", err)
	}
	for _, c := range []struct {
		name string
		off  uint64
		want error
	}{
		{"abort inside buffer", x + 8, ErrInvalid},
		{"abort free range", 2 * P, ErrInvalid},
		{"abort beyond end", 100 * P, ErrInvalid},
		{"abort allocated", y, ErrPermission},
	} {
		if _, err := a.ReservationAbort(c.off); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	for _, c := range []struct {
		name string
		off  uint64
	}{
		{"commit allocated", y},
		{"commit free range", 2 * P},
		{"commit inside buffer", x + 8},
		{"commit beyond end", 100 * P},
	} {
		if err := a.ReservationCommit(c.off, "z"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", c.name, err)
		}
	}
	for _, c := range []struct {
		name string
		off  uint64
	}{
		{"existing reserved", x},
		{"existing free range", 2 * P},
		{"existing inside buffer", y + 8},
		{"existing beyond end", 100 * P},
	} {
		if _, _, _, err := a.ReserveExisting(c.off); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", c.name, err)
		}
	}
	// Failed calls changed nothing.
	if a.CountBuffers() != 2 {
		t.Errorf("CountBuffers = %d, want 2", a.CountBuffers())
	}
	checkInvariants(t, a)

	// The free path: allocated -> reserved (data returned once) -> free.
	size, _, data, err := a.ReserveExisting(y)
	if err != nil || size != P || data != "y" {
		t.Fatalf("ReserveExisting = %d, %q, %v; want %d, \"y\", nil", size, data, err, P)
	}
	if _, _, _, err := a.ReserveExisting(y); !errors.Is(err, ErrNotFound) {
		t.Errorf("second ReserveExisting: %v, want ErrNotFound", err)
	}
	if _, err := a.ReservationAbort(y); err != nil {
		t.Errorf("abort after ReserveExisting: %v", err)
	}
	if _, err := New[int](0).ReserveNew(ReserveArgs{Size: 8}); !errors.Is(err, ErrNoSpace) {
		t.Errorf("empty allocator: %v, want ErrNoSpace", err)
	}
}

func TestDebugIDAndTakeForEach(t *testing.T) {
	a := New[string](16 * PageSize)
	type buf struct {
		off  uint64
		size uint64
		id   uint64
	}
	var bufs []buf
	for i, size := range []uint64{64, 128, 4096, 8} {
		r, err := a.ReserveNew(ReserveArgs{Size: size, DebugID: uint64(100 + i)})
		if err != nil {
			t.Fatal(err)
		}
		bufs = append(bufs, buf{r.Offset, size, uint64(100 + i)})
	}
	// bufs[1] stays reserved; bufs[2] is allocated then reserved again.
	for _, i := range []int{0, 2, 3} {
		if err := a.ReservationCommit(bufs[i].off, "data"+string(rune('0'+i))); err != nil {
			t.Fatal(err)
		}
	}
	size, id, data, err := a.ReserveExisting(bufs[2].off)
	if err != nil || size != 4096 || id != 102 || data != "data2" {
		t.Fatalf("ReserveExisting = %d, %d, %q, %v", size, id, data, err)
	}

	var got []buf
	var datas []string
	a.TakeForEach(func(offset, size, debugID uint64, data string) {
		got = append(got, buf{offset, size, debugID})
		datas = append(datas, data)
	})
	if len(got) != 2 || got[0] != bufs[0] || got[1] != bufs[3] || datas[0] != "data0" || datas[1] != "data3" {
		t.Fatalf("TakeForEach visited %+v with %q, want buffers 0 and 3", got, datas)
	}
	// The data was handed over: nothing is left to take.
	a.TakeForEach(func(offset, size, debugID uint64, data string) {
		if data != "" {
			t.Errorf("data %q still stored at %d", data, offset)
		}
	})
}

// TestRandomAgainstModel drives the allocator with random operations and
// compares every result with a brute-force model.
func TestRandomAgainstModel(t *testing.T) {
	const total = 64 * PageSize
	type mrange struct {
		offset, size uint64
		state        state
		oneway       bool
		pid          int32
		data         int
	}
	for seed := int64(1); seed <= 20; seed++ {
		rng := rand.New(rand.NewSource(seed))
		a := New[int](total)
		model := []mrange{{offset: 0, size: total, state: free}}
		freeOneway := uint64(total / 2)

		merge := func() {
			out := model[:0]
			for _, r := range model {
				if n := len(out); n > 0 && out[n-1].state == free && r.state == free {
					out[n-1].size += r.size
					continue
				}
				out = append(out, r)
			}
			model = out
		}
		liveOverlaps := func(p uint64, except int) bool {
			for i, r := range model {
				if i != except && r.state != free && r.offset < (p+1)*PageSize && r.offset+r.size > p*PageSize {
					return true
				}
			}
			return false
		}
		pick := func(want state) int {
			var idx []int
			for i, r := range model {
				if r.state == want {
					idx = append(idx, i)
				}
			}
			if len(idx) == 0 {
				return -1
			}
			return idx[rng.Intn(len(idx))]
		}

		for step := 0; step < 3000; step++ {
			switch op := rng.Intn(10); {
			case op < 4: // reserve
				size := uint64(8 * (1 + rng.Intn(3*PageSize/8)))
				if rng.Intn(4) == 0 {
					size = uint64(8 * (1 + rng.Intn(40)))
				}
				oneway := rng.Intn(3) == 0
				pid := int32(rng.Intn(3))
				// Model.
				best := -1
				for i, r := range model {
					if r.state == free && r.size >= size && (best < 0 || r.size < model[best].size) {
						best = i
					}
				}
				wantErr := best < 0 || (oneway && size > freeOneway)
				r, err := a.ReserveNew(ReserveArgs{Size: size, IsOneway: oneway, PID: pid})
				if wantErr {
					if !errors.Is(err, ErrNoSpace) {
						t.Fatalf("seed %d step %d: ReserveNew(%d, oneway=%v) = %+v, %v; want ErrNoSpace", seed, step, size, oneway, r, err)
					}
					break
				}
				if err != nil || r.Offset != model[best].offset {
					t.Fatalf("seed %d step %d: ReserveNew(%d) = %+v, %v; want offset %d", seed, step, size, r, err, model[best].offset)
				}
				if oneway {
					freeOneway -= size
				}
				old := model[best]
				nr := mrange{offset: old.offset, size: size, state: reserved, oneway: oneway, pid: pid}
				model = append(model[:best], append([]mrange{nr}, model[best:]...)...)
				model[best+1].offset += size
				model[best+1].size -= size
				if model[best+1].size == 0 {
					model = append(model[:best+1], model[best+2:]...)
				}
				wantSpam := false
				if oneway && freeOneway < total/10 {
					var sum, n uint64
					for _, m := range model {
						if m.state != free && m.oneway && m.pid == pid {
							sum += m.size
							n++
						}
					}
					wantSpam = n > 50 || sum > total/4
				}
				if r.OnewaySpamDetected != wantSpam {
					t.Fatalf("seed %d step %d: spam = %v, want %v", seed, step, r.OnewaySpamDetected, wantSpam)
				}
			case op < 7: // abort a reserved buffer
				i := pick(reserved)
				if i < 0 {
					break
				}
				r := model[i]
				var want []uint64
				for p := r.offset / PageSize; p <= (r.offset+r.size-1)/PageSize; p++ {
					if !liveOverlaps(p, i) {
						want = append(want, p)
					}
				}
				got, err := a.ReservationAbort(r.offset)
				if err != nil {
					t.Fatalf("seed %d step %d: abort %d: %v", seed, step, r.offset, err)
				}
				gp := pagesOf(got)
				if len(gp) != len(want) {
					t.Fatalf("seed %d step %d: abort %d+%d freed %v, want %v", seed, step, r.offset, r.size, gp, want)
				}
				for k := range gp {
					if gp[k] != want[k] {
						t.Fatalf("seed %d step %d: abort %d+%d freed %v, want %v", seed, step, r.offset, r.size, gp, want)
					}
				}
				if r.oneway {
					freeOneway += r.size
				}
				model[i].state = free
				model[i].oneway = false
				merge()
			case op < 8: // commit
				i := pick(reserved)
				if i < 0 {
					break
				}
				if err := a.ReservationCommit(model[i].offset, step); err != nil {
					t.Fatalf("seed %d step %d: commit: %v", seed, step, err)
				}
				model[i].state = allocated
				model[i].data = step
			default: // reserve an allocated buffer again
				i := pick(allocated)
				if i < 0 {
					break
				}
				size, _, data, err := a.ReserveExisting(model[i].offset)
				if err != nil || size != model[i].size || data != model[i].data {
					t.Fatalf("seed %d step %d: ReserveExisting = %d, %d, %v", seed, step, size, data, err)
				}
				model[i].state = reserved
			}
			if a.FreeOnewaySpace() != freeOneway {
				t.Fatalf("seed %d step %d: FreeOnewaySpace = %d, want %d", seed, step, a.FreeOnewaySpace(), freeOneway)
			}
			n := 0
			for _, m := range model {
				if m.state != free {
					n++
				}
			}
			if a.CountBuffers() != n {
				t.Fatalf("seed %d step %d: CountBuffers = %d, want %d", seed, step, a.CountBuffers(), n)
			}
			if step%50 == 0 {
				checkInvariants(t, a)
			}
		}
		checkInvariants(t, a)
	}
}
