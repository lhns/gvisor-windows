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

package maps_test

import (
	"fmt"
	"math"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

const (
	rbBusy    = 1 << 31
	rbDiscard = 1 << 30
	rbMetaPgs = 3 // RINGBUF_NR_META_PAGES: pg_off of the first data page
)

type ring struct {
	t        *testing.T
	f        *fakeEnv
	rb       maps.Ringbuf
	m        maps.Map
	mem      *ringMem
	size     uint64
	notified atomic.Int32
}

func newRing(t *testing.T, size uint32, layout []int) *ring {
	t.Helper()
	r := &ring{t: t, f: newFakeEnv(), size: uint64(size)}
	r.f.layout = layout
	r.m = newMap(t, spec(linux.BPF_MAP_TYPE_RINGBUF, 0, 0, size, 0), r.f)
	var ok bool
	r.rb, ok = r.m.(maps.Ringbuf)
	if !ok {
		t.Fatalf("%T is not a Ringbuf", r.m)
	}
	if len(r.f.rings) != 1 {
		t.Fatalf("%d ring allocations", len(r.f.rings))
	}
	r.mem = r.f.rings[0]
	r.rb.SetNotify(func() { r.notified.Add(1) })
	return r
}

func (r *ring) setConsumer(v uint64) {
	atomic.StoreUint64((*uint64)(unsafe.Pointer(&r.mem.cons[0])), v)
}

func (r *ring) reserve(size uint64) maps.RingbufRecord {
	r.t.Helper()
	rec, ok := r.rb.Reserve(size)
	if !ok {
		r.t.Fatalf("Reserve(%d) failed", size)
	}
	return rec
}

func round8(n uint64) uint64 { return (n + 7) &^ 7 }

// Layouts of the 4096-byte ring's data: single block and splits, including
// ones that put a record header alone in a block.
var ring4k = [][]int{
	nil,
	{2048, 2048},
	{8, 4088},
	{4088, 8},
	{1024, 1024, 1024, 1024},
	{8, 8, 4072, 8},
}

func TestRingbufElementOps(t *testing.T) {
	r := newRing(t, 4096, nil)
	defer r.m.Release()
	for _, flags := range []uint64{0, 1, 2, 4, ^uint64(0)} {
		wantErr(t, "Lookup", linuxerr.ENOTSUPP, r.m.Lookup(nil, nil, flags))
		wantErr(t, "Update", linuxerr.ENOTSUPP, r.m.Update(nil, nil, flags))
	}
	wantErr(t, "Delete", linuxerr.ENOTSUPP, r.m.Delete(nil))
	wantErr(t, "NextKey", linuxerr.ENOTSUPP, r.m.NextKey(nil, nil))
	wantErr(t, "NextKey", linuxerr.ENOTSUPP, r.m.NextKey([]byte{}, []byte{}))
	if r.m.ValueSizeUser() != 0 {
		t.Errorf("ValueSizeUser = %d", r.m.ValueSizeUser())
	}
	if _, ok := r.m.(maps.ProgMap); ok {
		t.Errorf("a ring buffer is not a table map")
	}
}

func TestRingbufChargeBeforeAlloc(t *testing.T) {
	r := newRing(t, 8192, nil)
	if ev := r.f.eventLog(); len(ev) != 2 || ev[0] != "charge" || ev[1] != "alloc" {
		t.Errorf("events = %v, want charge then alloc", ev)
	}
	if mu := r.m.MemoryUsage(); mu < 8192+rbMetaPgs*4096 {
		t.Errorf("MemoryUsage %d is below its pages", mu)
	}
	r.f.checkAccounting(t, r.m)
	if r.mem.released != 1 {
		t.Errorf("memory released %d times, want 1", r.mem.released)
	}
}

func TestRingbufReserveSubmit(t *testing.T) {
	r := newRing(t, 4096, nil)
	defer r.m.Release()
	if r.rb.Readable() {
		t.Error("an empty ring is readable")
	}
	rec := r.reserve(5)
	if rec.Pos != 8 || rec.Len != 5 {
		t.Fatalf("record = %+v, want Pos 8 Len 5", rec)
	}
	if got := r.mem.hdrLen(0); got != 5|rbBusy {
		t.Errorf("header len = %#x, want %#x", got, uint32(5|rbBusy))
	}
	if got := r.mem.hdrPgOff(0); got != rbMetaPgs {
		t.Errorf("header pg_off = %d, want %d", got, rbMetaPgs)
	}
	if got := r.mem.producerPos(); got != 16 {
		t.Errorf("producer_pos = %d, want 16 (8 header + 5 rounded up)", got)
	}
	if !r.rb.Readable() {
		t.Error("a ring with a reserved record is not readable (Linux counts producer_pos)")
	}
	wantErr(t, "RecordWrite", nil, r.rb.RecordWrite(rec, 0, []byte("hello")))
	r.rb.Submit(rec, false, 0)
	if got := r.mem.hdrLen(0); got != 5 {
		t.Errorf("committed header len = %#x, want 5", got)
	}
	if got := r.mem.dataAt(8, 5); string(got) != "hello" {
		t.Errorf("data = %q", got)
	}
	if r.notified.Load() != 1 {
		t.Errorf("notified %d times, want 1 (the consumer is at this record)", r.notified.Load())
	}

	rec2 := r.reserve(100)
	if rec2.Pos != 24 || rec2.Len != 100 {
		t.Fatalf("second record = %+v", rec2)
	}
	if got := r.mem.producerPos(); got != 16+112 {
		t.Errorf("producer_pos = %d, want 128", got)
	}
	// pending_pos, next to producer_pos in the producer page, moved past the
	// committed first record.
	if got := get64(r.mem.prod[8:]); got != 16 {
		t.Errorf("pending_pos = %d, want 16", got)
	}
	r.rb.Submit(rec2, true, 0)
	if got := r.mem.hdrLen(16); got != 100|rbDiscard {
		t.Errorf("discarded header len = %#x, want %#x", got, uint32(100|rbDiscard))
	}
	if got := r.mem.hdrPgOff(16); got != rbMetaPgs {
		t.Errorf("pg_off = %d", got)
	}
	if r.notified.Load() != 1 {
		t.Errorf("notified %d times; the consumer is not at the second record", r.notified.Load())
	}
	if r.mem.released != 0 {
		t.Error("memory released early")
	}
	r.mem.checkGuards(t)
}

func TestRingbufZeroAndLargestRecords(t *testing.T) {
	r := newRing(t, 4096, nil)
	defer r.m.Release()
	rec := r.reserve(0)
	if rec.Len != 0 || rec.Pos != 8 || r.mem.producerPos() != 8 {
		t.Errorf("zero-size record %+v, producer_pos %d", rec, r.mem.producerPos())
	}
	r.rb.Submit(rec, false, 0)
	r.setConsumer(8)
	for _, size := range []uint64{4096, 4089, 4088, 1 << 32, math.MaxUint32 / 4, math.MaxUint32/4 + 1, math.MaxUint64} {
		if _, ok := r.rb.Reserve(size); ok {
			t.Errorf("Reserve(%d) succeeded", size)
		}
	}
	if got := r.mem.producerPos(); got != 8 {
		t.Errorf("failed reserves moved producer_pos to %d", got)
	}
	// A record that would fill the whole ring never fits (a full lap ahead of
	// the consumer); one word less does.
	if _, ok := r.rb.Reserve(4081); ok {
		t.Error("Reserve(4081) succeeded with the consumer caught up")
	}
	r2, ok := r.rb.Reserve(4080)
	if !ok {
		t.Fatal("Reserve(4080) failed with the consumer caught up")
	}
	if r2.Pos != 16 {
		t.Errorf("Pos = %d", r2.Pos)
	}
	r.mem.checkGuards(t)
}

func TestRingbufFullAndConsumer(t *testing.T) {
	r := newRing(t, 4096, nil)
	defer r.m.Release()
	rec := r.reserve(4080) // 4088 bytes of the ring
	r.rb.Submit(rec, false, 0)
	if _, ok := r.rb.Reserve(1); ok {
		t.Fatal("Reserve succeeded with the ring full")
	}
	if _, ok := r.rb.Reserve(0); !ok {
		// 8 bytes: 4088 + 8 = 4096, 4096 - 0 > 4095: it must fail too.
	} else {
		t.Fatal("a reserve that fills the ring beyond mask succeeded")
	}
	r.setConsumer(4088)
	rec2, ok := r.rb.Reserve(1)
	if !ok {
		t.Fatal("Reserve failed after the consumer caught up")
	}
	if rec2.Pos != 4088+8 {
		t.Errorf("Pos = %d", rec2.Pos)
	}
}

// The producer cannot overtake an uncommitted record, whatever consumer_pos
// says.
func TestRingbufPendingBlocksProducer(t *testing.T) {
	r := newRing(t, 4096, nil)
	defer r.m.Release()
	a := r.reserve(1000) // busy until the end of the test
	b := r.reserve(1000)
	r.rb.Submit(b, false, 0)
	r.setConsumer(2016) // the consumer claims all of it
	c := r.reserve(2000)
	if _, ok := r.rb.Reserve(200); ok {
		t.Fatal("Reserve succeeded a ring's length past an uncommitted record")
	}
	r.rb.Submit(c, false, 0)
	if _, ok := r.rb.Reserve(200); ok {
		t.Fatal("Reserve succeeded while the first record is still busy")
	}
	r.rb.Submit(a, false, 0)
	r.setConsumer(4024)
	if _, ok := r.rb.Reserve(200); !ok {
		t.Fatal("Reserve failed after the first record committed")
	}
	r.mem.checkGuards(t)
}

func TestRingbufRecordBounds(t *testing.T) {
	r := newRing(t, 4096, nil)
	defer r.m.Release()
	rec := r.reserve(5)
	buf := make([]byte, 6)
	wantErr(t, "write 5 at 0", nil, r.rb.RecordWrite(rec, 0, buf[:5]))
	wantErr(t, "write 6 at 0", linuxerr.EFAULT, r.rb.RecordWrite(rec, 0, buf))
	wantErr(t, "write 1 at 5", linuxerr.EFAULT, r.rb.RecordWrite(rec, 5, buf[:1]))
	wantErr(t, "write 0 at 5", nil, r.rb.RecordWrite(rec, 5, nil))
	wantErr(t, "write 2 at 4", linuxerr.EFAULT, r.rb.RecordWrite(rec, 4, buf[:2]))
	wantErr(t, "write 2 at 0xFFFFFFFF", linuxerr.EFAULT, r.rb.RecordWrite(rec, 0xFFFFFFFF, buf[:2]))
	wantErr(t, "read 6", linuxerr.EFAULT, r.rb.RecordRead(rec, 0, buf))
	wantErr(t, "read 2 at 4", linuxerr.EFAULT, r.rb.RecordRead(rec, 4, buf[:2]))
	wantErr(t, "read 2 at 0xFFFFFFFF", linuxerr.EFAULT, r.rb.RecordRead(rec, 0xFFFFFFFF, buf[:2]))
	wantErr(t, "read 5", nil, r.rb.RecordRead(rec, 0, buf[:5]))
	r.mem.checkGuards(t)
}

// A record that wraps past the end of Data, in every block layout.
func TestRingbufWrap(t *testing.T) {
	for _, layout := range ring4k {
		t.Run(fmt.Sprint(layout), func(t *testing.T) {
			r := newRing(t, 4096, layout)
			defer r.m.Release()
			first := r.reserve(4000) // 4008 bytes
			r.rb.Submit(first, false, 0)
			r.setConsumer(4008)

			rec := r.reserve(100) // header at 4008, data 4016..4116 wraps 20 bytes
			if rec.Pos != 4016 {
				t.Fatalf("Pos = %d, want 4016", rec.Pos)
			}
			if got := r.mem.hdrLen(4008); got != 100|rbBusy {
				t.Errorf("header at 4008 = %#x", got)
			}
			pat := make([]byte, 100)
			for i := range pat {
				pat[i] = byte(i + 1)
			}
			wantErr(t, "RecordWrite", nil, r.rb.RecordWrite(rec, 0, pat))
			if got := r.mem.dataAt(4016, 80); !eq(got, pat[:80]) {
				t.Errorf("tail = %x", got)
			}
			if got := r.mem.dataAt(0, 20); !eq(got, pat[80:]) {
				t.Errorf("wrapped head = %x, want %x", got, pat[80:])
			}
			out := make([]byte, 60)
			wantErr(t, "RecordRead across the wrap", nil, r.rb.RecordRead(rec, 30, out))
			if !eq(out, pat[30:90]) {
				t.Errorf("read = %x, want %x", out, pat[30:90])
			}
			// A write that starts after the wrap point.
			wantErr(t, "RecordWrite after the wrap", nil, r.rb.RecordWrite(rec, 90, []byte{9, 9, 9, 9, 9}))
			if got := r.mem.dataAt(10, 5); !eq(got, []byte{9, 9, 9, 9, 9}) {
				t.Errorf("data at 10 = %x", got)
			}
			r.rb.Submit(rec, false, 0)
			if got := r.mem.hdrLen(4008); got != 100 {
				t.Errorf("committed header = %#x", got)
			}
			if got := r.mem.producerPos(); got != 4008+112 {
				t.Errorf("producer_pos = %d", got)
			}
			r.mem.checkGuards(t)
		})
	}
}

// Many records of mixed sizes over several laps, with a model of the
// producer and consumer, in every layout. Checks positions, headers and that
// no record's data is disturbed before the consumer is done with it.
func TestRingbufModel(t *testing.T) {
	for _, layout := range ring4k {
		t.Run(fmt.Sprint(layout), func(t *testing.T) {
			r := newRing(t, 4096, layout)
			defer r.m.Release()
			runModel(t, r, rand.New(rand.NewSource(42)), false)
		})
	}
}

type modelRec struct {
	rec     maps.RingbufRecord
	hdrPos  uint64
	endPos  uint64
	pat     []byte
	busy    bool
	discard bool
}

func fill(rng *rand.Rand, n int) []byte {
	p := make([]byte, n)
	rng.Read(p)
	return p
}

// runModel drives r with random operations. With hostile set, consumer_pos is
// random garbage before every reserve and only the producer-side invariants
// are checked.
func runModel(t *testing.T, r *ring, rng *rand.Rand, hostile bool) {
	t.Helper()
	mask := r.size - 1
	var recs []*modelRec // oldest first, not yet consumed
	var prod, cons uint64
	pendModel := func() uint64 {
		for _, m := range recs {
			if m.busy {
				return m.hdrPos
			}
		}
		return prod
	}
	for step := 0; step < 4000; step++ {
		switch op := rng.Intn(10); {
		case op < 5: // reserve
			size := uint64(rng.Intn(600))
			if rng.Intn(20) == 0 {
				size = uint64(rng.Intn(int(r.size) + 100))
			}
			ln := round8(size + 8)
			pend := pendModel()
			if hostile {
				choices := []uint64{0, prod, prod + 1, prod + r.size, prod - 1, prod + 1<<40, math.MaxUint64, math.MaxUint64 - 7, uint64(rng.Int63()), prod + ln, cons}
				r.setConsumer(choices[rng.Intn(len(choices))])
			}
			rec, ok := r.rb.Reserve(size)
			if ok {
				if ln > r.size {
					t.Fatalf("step %d: Reserve(%d) succeeded in a %d ring", step, size, r.size)
				}
				if rec.Pos != prod+8 || uint64(rec.Len) != size {
					t.Fatalf("step %d: record %+v, want Pos %d Len %d", step, rec, prod+8, size)
				}
				if prod+ln-pend > mask {
					t.Fatalf("step %d: record [%d,%d) reaches into the uncommitted data from %d", step, prod, prod+ln, pend)
				}
				if !hostile && prod+ln-cons > mask {
					t.Fatalf("step %d: record [%d,%d) is more than a ring ahead of consumer %d", step, prod, prod+ln, cons)
				}
				m := &modelRec{rec: rec, hdrPos: prod, endPos: prod + ln, pat: fill(rng, int(size)), busy: true}
				if got := r.mem.hdrLen(prod & mask); got != uint32(size)|rbBusy {
					t.Fatalf("step %d: header %#x", step, got)
				}
				if got, want := r.mem.hdrPgOff(prod&mask), uint32(rbMetaPgs+(prod&mask)>>12); got != want {
					t.Fatalf("step %d: pg_off %d, want %d", step, got, want)
				}
				wantErr(t, "RecordWrite", nil, r.rb.RecordWrite(rec, 0, m.pat))
				recs = append(recs, m)
				prod += ln
				if got := r.mem.producerPos(); got != prod {
					t.Fatalf("step %d: producer_pos %d, want %d", step, got, prod)
				}
			} else if !hostile {
				if ln <= r.size && prod+ln-pend <= mask && prod+ln-cons <= mask {
					t.Fatalf("step %d: Reserve(%d) failed with room (prod %d, pend %d, cons %d)", step, size, prod, pend, cons)
				}
			}
			if hostile {
				r.setConsumer(cons)
			}
		case op < 8: // commit a random busy record
			var busy []*modelRec
			for _, m := range recs {
				if m.busy {
					busy = append(busy, m)
				}
			}
			if len(busy) == 0 {
				continue
			}
			m := busy[rng.Intn(len(busy))]
			if hostile {
				// A busy record's data must be intact: nothing overwrote it.
				got := make([]byte, len(m.pat))
				wantErr(t, "RecordRead", nil, r.rb.RecordRead(m.rec, 0, got))
				if !eq(got, m.pat) {
					t.Fatalf("step %d: a busy record at %d was overwritten", step, m.hdrPos)
				}
			}
			m.busy = false
			m.discard = rng.Intn(4) == 0
			r.rb.Submit(m.rec, m.discard, 0)
			want := uint32(len(m.pat))
			if m.discard {
				want |= rbDiscard
			}
			if got := r.mem.hdrLen(m.hdrPos & mask); got != want {
				t.Fatalf("step %d: committed header %#x, want %#x", step, got, want)
			}
		default: // consumer
			if hostile {
				continue
			}
			for len(recs) > 0 && !recs[0].busy {
				m := recs[0]
				if want := uint32(len(m.pat)); true {
					exp := want
					if m.discard {
						exp |= rbDiscard
					}
					if got := r.mem.hdrLen(m.hdrPos & mask); got != exp {
						t.Fatalf("step %d: header of a record about to be consumed %#x, want %#x", step, got, exp)
					}
				}
				got := make([]byte, len(m.pat))
				wantErr(t, "RecordRead", nil, r.rb.RecordRead(m.rec, 0, got))
				if !eq(got, m.pat) {
					t.Fatalf("step %d: data of the record at %d was disturbed before it was consumed", step, m.hdrPos)
				}
				cons = m.endPos
				recs = recs[1:]
			}
			r.setConsumer(cons)
		}
	}
	r.mem.checkGuards(t)
}

// consumer_pos is guest-writable: whatever it holds, Reserve stays inside
// the ring and never lands on an uncommitted record.
func TestRingbufHostileConsumer(t *testing.T) {
	for _, layout := range ring4k {
		t.Run(fmt.Sprint(layout), func(t *testing.T) {
			r := newRing(t, 4096, layout)
			defer r.m.Release()
			runModel(t, r, rand.New(rand.NewSource(7)), true)
		})
	}
}

func TestRingbufHostileConsumerValues(t *testing.T) {
	r := newRing(t, 4096, nil)
	defer r.m.Release()
	busy := r.reserve(8)
	wantErr(t, "write", nil, r.rb.RecordWrite(busy, 0, []byte("12345678")))
	for _, cons := range []uint64{0, 16, 17, 4096, 1 << 32, 1 << 63, math.MaxUint64, math.MaxUint64 - 15, 16 + 4096, 16 - 1 + 1<<20} {
		r.setConsumer(cons)
		rec, ok := r.rb.Reserve(1000)
		if ok {
			if rec.Pos-8 != r.mem.producerPos()-1008 {
				t.Errorf("cons %#x: record at %d, producer_pos %d", cons, rec.Pos, r.mem.producerPos())
			}
			r.rb.Submit(rec, true, 0)
		}
		got := make([]byte, 8)
		wantErr(t, "read", nil, r.rb.RecordRead(busy, 0, got))
		if string(got) != "12345678" {
			t.Fatalf("cons %#x: the busy record was overwritten: %q", cons, got)
		}
	}
	r.mem.checkGuards(t)
}

func TestRingbufWakeup(t *testing.T) {
	r := newRing(t, 4096, nil)
	defer r.m.Release()
	var recs []maps.RingbufRecord
	for i := 0; i < 8; i++ {
		recs = append(recs, r.reserve(8)) // 16 bytes each, headers at 0, 16, 32, ...
	}
	n := func() int32 { return r.notified.Load() }
	want := int32(0)
	check := func(what string, wake bool) {
		t.Helper()
		if wake {
			want++
		}
		if n() != want {
			t.Errorf("%s: %d notifications, want %d", what, n(), want)
		}
	}

	r.setConsumer(0)
	r.rb.Submit(recs[0], false, 0)
	check("consumer waits at the record", true)
	r.rb.Submit(recs[1], false, 0)
	check("consumer is elsewhere", false)
	r.rb.Submit(recs[2], false, linux.BPF_RB_FORCE_WAKEUP)
	check("FORCE_WAKEUP", true)
	r.setConsumer(48)
	r.rb.Submit(recs[3], false, linux.BPF_RB_NO_WAKEUP)
	check("NO_WAKEUP at the consumer", false)
	r.setConsumer(64)
	r.rb.Submit(recs[4], true, 0)
	check("discard wakes as submit", true)
	r.setConsumer(4096 + 80) // masked: 80
	r.rb.Submit(recs[5], false, 0)
	check("consumer_pos is masked", true)
	r.setConsumer(96)
	r.rb.Submit(recs[6], false, linux.BPF_RB_NO_WAKEUP|linux.BPF_RB_FORCE_WAKEUP)
	check("FORCE beats NO", true)
	r.setConsumer(0)
	r.rb.Submit(recs[7], false, 1<<40) // unknown flags are ignored
	check("unknown flags", false)
}

func TestRingbufReadable(t *testing.T) {
	r := newRing(t, 4096, nil)
	defer r.m.Release()
	if r.rb.Readable() {
		t.Fatal("readable when empty")
	}
	rec := r.reserve(8)
	r.rb.Submit(rec, false, 0)
	if !r.rb.Readable() {
		t.Error("not readable with a committed record")
	}
	r.setConsumer(16)
	if r.rb.Readable() {
		t.Error("readable when the consumer caught up")
	}
	r.setConsumer(5) // garbage: Linux reports readable while producer != consumer
	if !r.rb.Readable() {
		t.Error("not readable with consumer_pos != producer_pos")
	}
}

func TestRingbufSubmitIgnoresBadRecords(t *testing.T) {
	r := newRing(t, 4096, nil)
	defer r.m.Release()
	rec := r.reserve(8)
	r.rb.Submit(rec, false, 0)
	before := r.notified.Load()
	// A second commit of the same record must not turn it into a discard or
	// wake anyone.
	r.rb.Submit(rec, true, linux.BPF_RB_FORCE_WAKEUP)
	if got := r.mem.hdrLen(0); got != 8 {
		t.Errorf("header after a double submit = %#x, want 8", got)
	}
	if r.notified.Load() != before {
		t.Errorf("double submit notified")
	}
	for _, bad := range []maps.RingbufRecord{{Pos: 0, Len: 0}, {Pos: 7, Len: 1}, {Pos: 123456, Len: 4}, {Pos: math.MaxUint64, Len: math.MaxUint32}, {Pos: 4096 + 8, Len: 8}} {
		r.rb.Submit(bad, true, 0)
	}
	if got := r.mem.hdrLen(0); got != 8 {
		t.Errorf("header after submitting bad records = %#x", got)
	}
	if got := r.mem.producerPos(); got != 16 {
		t.Errorf("producer_pos = %d", got)
	}
	r.mem.checkGuards(t)
}

func TestRingbufConcurrent(t *testing.T) {
	const workers, perWorker = 4, 1500
	r := newRing(t, 1<<20, []int{1 << 19, 1 << 19})
	defer r.m.Release()
	var wg sync.WaitGroup
	var total atomic.Uint64
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(w)))
			for i := 0; i < perWorker; i++ {
				size := uint64(rng.Intn(200))
				rec, ok := r.rb.Reserve(size)
				if !ok {
					t.Errorf("worker %d: Reserve(%d) failed", w, size)
					return
				}
				total.Add(round8(size + 8))
				pat := make([]byte, size)
				for j := range pat {
					pat[j] = byte(w + 1)
				}
				if err := r.rb.RecordWrite(rec, 0, pat); err != nil {
					t.Errorf("RecordWrite: %v", err)
					return
				}
				got := make([]byte, size)
				if err := r.rb.RecordRead(rec, 0, got); err != nil || !eq(got, pat) {
					t.Errorf("worker %d: record overlapped another (err %v)", w, err)
					return
				}
				r.rb.Submit(rec, false, 0)
			}
		}(w)
	}
	wg.Wait()
	prod := r.mem.producerPos()
	if prod != total.Load() {
		t.Fatalf("producer_pos = %d, want %d", prod, total.Load())
	}
	// The records tile [0, prod) with no busy bit left.
	var pos uint64
	n := 0
	for pos < prod {
		l := r.mem.hdrLen(pos)
		if l&(rbBusy|rbDiscard) != 0 {
			t.Fatalf("record at %d has flags %#x", pos, l)
		}
		pos += round8(uint64(l) + 8)
		n++
	}
	if pos != prod || n != workers*perWorker {
		t.Errorf("records end at %d (want %d), %d records (want %d)", pos, prod, n, workers*perWorker)
	}
	r.mem.checkGuards(t)
}

// TestRingbufConcurrentConsumer runs producers in rounds, with Readable
// polled all along, and the consumer moving consumer_pos up between rounds
// (-race). It is not concurrent with the producers: the ring reads
// consumer_pos with a plain copy (the guest owns that memory and may write it
// at any time, which the ring tolerates), and the race detector would flag
// this test's own writer.
func TestRingbufConcurrentConsumer(t *testing.T) {
	const workers, rounds, perWorker = 4, 20, 300
	r := newRing(t, 1<<16, nil)
	defer r.m.Release()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				r.rb.Readable()
			}
		}
	}()
	for round := 0; round < rounds; round++ {
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < perWorker; i++ {
					rec, ok := r.rb.Reserve(24)
					if !ok {
						continue // full until the consumer catches up
					}
					if err := r.rb.RecordWrite(rec, 0, make([]byte, 24)); err != nil {
						t.Errorf("RecordWrite: %v", err)
						return
					}
					r.rb.Submit(rec, i%5 == 0, 0)
				}
			}()
		}
		wg.Wait()
		r.setConsumer(r.mem.producerPos())
	}
	close(stop)
	<-done
	r.mem.checkGuards(t)
}
