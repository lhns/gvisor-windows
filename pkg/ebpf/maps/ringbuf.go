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

// Ring buffers follow kernel/bpf/ringbuf.c at Linux a79543c1.

package maps

import (
	"math"
	"math/bits"
	"sort"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sync"
)

const (
	// rbMetaPages is RINGBUF_NR_META_PAGES: the non-mmapable page, the
	// consumer page and the producer page. A record header's pg_off counts
	// pages from the start of struct bpf_ringbuf.
	rbMetaPages = 3
	// rbMaxRecordSize is RINGBUF_MAX_RECORD_SZ.
	rbMaxRecordSize = math.MaxUint32 / 4
	// rbCreateFlagMask is RINGBUF_CREATE_FLAG_MASK without BPF_F_RB_OVERWRITE,
	// which is newer than the kernel 7.0 the parity cases run against.
	rbCreateFlagMask = linux.BPF_F_NUMA_NODE
)

// rbEntry is the private record of one reserved record, from the oldest
// uncommitted one to the newest. The ring never reads headers back from
// shared memory: the guest can map it.
type rbEntry struct {
	pos  uint64 // header position (unmasked)
	size uint32
	busy bool
}

// ringbuf implements Ringbuf.
type ringbuf struct {
	spec     Spec
	env      Env
	mem      RingbufMemory
	usage    uint64
	released atomic.Bool

	size, mask uint64
	blocks     []safemem.Block
	starts     []uint64
	notify     func()

	mu   sync.Mutex // rb->spinlock
	prod uint64     // producer_pos
	pend uint64     // pending_pos
	q    []rbEntry
	qh   int // index of the oldest entry
}

func newRingbuf(spec Spec, env Env) (Map, error) {
	// ringbuf_map_alloc.
	if spec.Flags&^rbCreateFlagMask != 0 {
		return nil, linuxerr.EINVAL
	}
	if spec.KeySize != 0 || spec.ValueSize != 0 || spec.MaxEntries == 0 ||
		bits.OnesCount32(spec.MaxEntries) != 1 || spec.MaxEntries%pageSize != 0 {
		return nil, linuxerr.EINVAL
	}
	// ringbuf_map_mem_usage.
	dataPages := uint64(spec.MaxEntries) / pageSize
	usage := sizeofRingbufMap + (rbMetaPages+dataPages)*pageSize + (rbMetaPages+2*dataPages)*sizeofPtr
	if err := env.Charge(usage); err != nil {
		return nil, err
	}
	mem, err := env.AllocRingbuf(uint64(spec.MaxEntries))
	if err != nil {
		env.Uncharge(usage)
		return nil, err
	}
	r := &ringbuf{spec: spec, env: env, mem: mem, usage: usage, size: uint64(spec.MaxEntries), mask: uint64(spec.MaxEntries) - 1}
	var off uint64
	for bs := mem.Data; !bs.IsEmpty(); bs = bs.Tail() {
		b := bs.Head()
		if b.Len()%8 != 0 {
			r.badMemory()
			return nil, linuxerr.EINVAL
		}
		r.blocks = append(r.blocks, b)
		r.starts = append(r.starts, off)
		off += uint64(b.Len())
	}
	if off != r.size || mem.Consumer.Len() < 8 || mem.Producer.Len() < 16 {
		r.badMemory()
		return nil, linuxerr.EINVAL
	}
	return r, nil
}

func (r *ringbuf) badMemory() {
	if r.mem.Release != nil {
		r.mem.Release()
	}
	r.env.Uncharge(r.usage)
}

func (r *ringbuf) Spec() Spec            { return r.spec }
func (r *ringbuf) Flags() uint32         { return r.spec.Flags }
func (r *ringbuf) ValueSizeUser() uint32 { return 0 }
func (r *ringbuf) MemoryUsage() uint64   { return r.usage }

func (r *ringbuf) Release() {
	if r.released.CompareAndSwap(false, true) {
		if r.mem.Release != nil {
			r.mem.Release()
		}
		r.env.Uncharge(r.usage)
	}
}

// The element commands are not supported (ringbuf_map_lookup_elem and
// friends return -ENOTSUPP).
func (r *ringbuf) Lookup(key, value []byte, flags uint64) error { return linuxerr.ENOTSUPP }
func (r *ringbuf) Update(key, value []byte, flags uint64) error { return linuxerr.ENOTSUPP }
func (r *ringbuf) Delete(key []byte) error                      { return linuxerr.ENOTSUPP }
func (r *ringbuf) NextKey(key, next []byte) error               { return linuxerr.ENOTSUPP }
func (r *ringbuf) SetNotify(f func())                           { r.notify = f }

// blockAt returns the block holding data offset p and p's offset in it.
func (r *ringbuf) blockAt(p uint64) (safemem.Block, uint64) {
	i := sort.Search(len(r.starts), func(i int) bool { return r.starts[i] > p }) - 1
	return r.blocks[i].DropFirst64(p - r.starts[i]), p - r.starts[i]
}

// loadConsumer reads consumer_pos, which the guest writes: it is only ever
// used as a bound that makes Reserve fail or as a wakeup hint. A torn read is
// as hostile as any other value.
func (r *ringbuf) loadConsumer() (uint64, bool) {
	var b [8]byte
	if n, _ := safemem.Copy(safemem.BlockFromSafeSlice(b[:]), r.mem.Consumer.TakeFirst(8)); n != 8 {
		return 0, false
	}
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56, true
}

// Reserve is __bpf_ringbuf_reserve.
func (r *ringbuf) Reserve(size uint64) (RingbufRecord, bool) {
	if size > rbMaxRecordSize {
		return RingbufRecord{}, false
	}
	ln := roundUp8(size + linux.BPF_RINGBUF_HDR_SZ)
	if ln > r.size {
		return RingbufRecord{}, false
	}
	cons, ok := r.loadConsumer()
	if !ok {
		return RingbufRecord{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Move pending_pos over committed records.
	for r.qh < len(r.q) && !r.q[r.qh].busy {
		r.pend += roundUp8(uint64(r.q[r.qh].size) + linux.BPF_RINGBUF_HDR_SZ)
		r.qh++
	}
	if r.qh > 1024 && r.qh*2 > len(r.q) {
		r.q = append(r.q[:0], r.q[r.qh:]...)
		r.qh = 0
	}
	newProd := r.prod + ln
	// bpf_ringbuf_has_space: not a ring ahead of the oldest uncommitted
	// record, nor of the consumer. Unsigned wraparound makes a consumer_pos
	// ahead of the producer fail too.
	if newProd-r.pend > r.mask || newProd-cons > r.mask {
		return RingbufRecord{}, false
	}
	hdr, _ := r.blockAt(r.prod & r.mask)
	pgOff := uint64(rbMetaPages + (r.prod&r.mask)>>12)
	if _, err := safemem.SwapUint64(hdr, pgOff<<32|(size|linux.BPF_RINGBUF_BUSY_BIT)); err != nil {
		return RingbufRecord{}, false
	}
	rec := RingbufRecord{Pos: r.prod + linux.BPF_RINGBUF_HDR_SZ, Len: uint32(size)}
	r.q = append(r.q, rbEntry{pos: r.prod, size: uint32(size), busy: true})
	r.prod = newProd
	// pending_pos shares the producer page, after producer_pos. The producer
	// is stored last, with a release, as smp_store_release does.
	safemem.SwapUint64(r.mem.Producer.DropFirst(8), r.pend)
	safemem.SwapUint64(r.mem.Producer, newProd)
	return rec, true
}

// Submit is bpf_ringbuf_commit.
func (r *ringbuf) Submit(rec RingbufRecord, discard bool, flags uint64) {
	hdrPos := rec.Pos - linux.BPF_RINGBUF_HDR_SZ
	r.mu.Lock()
	live := r.q[r.qh:]
	i := sort.Search(len(live), func(i int) bool { return live[i].pos >= hdrPos })
	if i == len(live) || live[i].pos != hdrPos || !live[i].busy {
		r.mu.Unlock()
		return
	}
	e := &live[i]
	e.busy = false
	newLen := e.size
	if discard {
		newLen |= linux.BPF_RINGBUF_DISCARD_BIT
	}
	hdr, _ := r.blockAt(hdrPos & r.mask)
	safemem.SwapUint32(hdr, newLen)
	r.mu.Unlock()

	// Wake the consumer if it waits at this record, or when asked to.
	wake := flags&linux.BPF_RB_FORCE_WAKEUP != 0
	if !wake && flags&linux.BPF_RB_NO_WAKEUP == 0 {
		if cons, ok := r.loadConsumer(); ok && cons&r.mask == hdrPos&r.mask {
			wake = true
		}
	}
	if wake && r.notify != nil {
		r.notify()
	}
}

// Readable is ringbuf_avail_data_sz != 0: like Linux it counts reserved
// records and trusts consumer_pos only for this answer.
func (r *ringbuf) Readable() bool {
	cons, ok := r.loadConsumer()
	if !ok {
		return false
	}
	r.mu.Lock()
	prod := r.prod
	r.mu.Unlock()
	return prod-cons != 0
}

func (r *ringbuf) copyData(pos uint64, buf []byte, write bool) error {
	for len(buf) > 0 {
		p := pos & r.mask
		blk, inBlk := r.blockAt(p)
		n := min(len(buf), blk.Len())
		_ = inBlk
		bb := safemem.BlockFromSafeSlice(buf[:n])
		var got int
		var err error
		if write {
			got, err = safemem.Copy(blk.TakeFirst(n), bb)
		} else {
			got, err = safemem.Copy(bb, blk.TakeFirst(n))
		}
		if err != nil || got != n {
			return linuxerr.EFAULT
		}
		buf = buf[n:]
		pos += uint64(n)
	}
	return nil
}

func (r *ringbuf) RecordRead(rec RingbufRecord, off uint32, buf []byte) error {
	if uint64(off)+uint64(len(buf)) > uint64(rec.Len) {
		return linuxerr.EFAULT
	}
	return r.copyData(rec.Pos+uint64(off), buf, false)
}

func (r *ringbuf) RecordWrite(rec RingbufRecord, off uint32, buf []byte) error {
	if uint64(off)+uint64(len(buf)) > uint64(rec.Len) {
		return linuxerr.EFAULT
	}
	return r.copyData(rec.Pos+uint64(off), buf, true)
}
