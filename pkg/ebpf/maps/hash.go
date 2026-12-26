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

// Hash tables follow kernel/bpf/hashtab.c at Linux a79543c1.

package maps

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"math/rand/v2"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sync"
)

// elem is one hash element. Elements are never reused: a delete unlinks one
// and a later insert allocates a new one, so a value slice a program holds
// stays valid (the GC stands in for RCU).
type elem struct {
	next *elem
	key  []byte
	// val is ncpu slots of ew words for per-CPU maps, else ew words.
	val []uint64
}

// bucket is one hash chain with its lock (struct bucket).
type bucket struct {
	mu   sync.Mutex
	head *elem
}

// hashMap is HASH, PERCPU_HASH and (through devmapHash) DEVMAP_HASH.
type hashMap struct {
	spec     Spec
	flags    uint32
	env      Env
	percpu   bool
	ncpu     int
	ew       int // words per value slot: round_up(value_size, 8) / 8
	buckets  []bucket
	mask     uint32
	seed     uint64
	max      int64
	count    atomic.Int64
	usage    uint64
	released atomic.Bool
}

func newHash(spec Spec, env Env) (Map, error) {
	percpu := spec.Type == linux.BPF_MAP_TYPE_PERCPU_HASH
	// htab_map_alloc_check.
	if spec.Flags&^hashFlagMask != 0 || !flagsAccessOK(spec.Flags) {
		return nil, linuxerr.EINVAL
	}
	if percpu && numaNode(spec) != noNUMANode {
		return nil, linuxerr.EINVAL
	}
	if spec.MaxEntries == 0 || spec.KeySize == 0 || spec.ValueSize == 0 {
		return nil, linuxerr.EINVAL
	}
	if uint64(spec.KeySize)+uint64(spec.ValueSize) >= kmallocMaxSize-htabElemLRUSize {
		return nil, linuxerr.E2BIG
	}
	if percpu && roundUp8(uint64(spec.ValueSize)) > pcpuMinUnitSize {
		return nil, linuxerr.E2BIG
	}
	// htab_map_alloc.
	if spec.MaxEntries > maxHashBuckets {
		return nil, linuxerr.E2BIG
	}
	nb := uint64(1) << bits.Len64(uint64(spec.MaxEntries)-1)
	ew := roundUp8(uint64(spec.ValueSize))
	// htab_map_mem_usage, preallocated: BPF_F_NO_PREALLOC maps are charged
	// as if full, so the cap bounds them too.
	elemSize := sizeofHtabElemHead + roundUp8(uint64(spec.KeySize))
	entries := uint64(spec.MaxEntries)
	usage := sizeofBpfHtab + htabBucketSize*nb
	if percpu {
		elemSize += sizeofPtr
		usage += elemSize*entries + ew*uint64(env.NCPU)*entries
	} else {
		elemSize += ew
		usage += elemSize*(entries+uint64(env.NCPU)) + sizeofPtr*uint64(env.NCPU)
	}
	h, err := newHashMap(spec, env, spec.Flags, percpu, nb, usage)
	if err != nil {
		return nil, err
	}
	return h, nil
}

// newHashMap charges usage and then allocates the buckets.
func newHashMap(spec Spec, env Env, flags uint32, percpu bool, nb uint64, usage uint64) (*hashMap, error) {
	if err := env.Charge(usage); err != nil {
		return nil, err
	}
	h := &hashMap{
		spec:    spec,
		flags:   flags,
		env:     env,
		percpu:  percpu,
		ncpu:    env.NCPU,
		ew:      int(roundUp8(uint64(spec.ValueSize)) / 8),
		buckets: make([]bucket, nb),
		mask:    uint32(nb - 1),
		max:     int64(spec.MaxEntries),
		usage:   usage,
	}
	if spec.Flags&linux.BPF_F_ZERO_SEED == 0 {
		h.seed = rand.Uint64()
	}
	return h, nil
}

func (h *hashMap) Spec() Spec          { return h.spec }
func (h *hashMap) Flags() uint32       { return h.flags }
func (h *hashMap) MemoryUsage() uint64 { return h.usage }

func (h *hashMap) ValueSizeUser() uint32 {
	if h.percpu {
		return uint32(h.ncpu * h.ew * 8)
	}
	return h.spec.ValueSize
}

func (h *hashMap) Release() {
	if h.released.CompareAndSwap(false, true) {
		h.env.Uncharge(h.usage)
	}
}

// hash mixes the key with the map's seed (htab_map_hash's jhash role).
func (h *hashMap) hash(key []byte) uint32 {
	x := h.seed ^ uint64(len(key))*0x9E3779B97F4A7C15
	for len(key) >= 8 {
		x = (x ^ binary.LittleEndian.Uint64(key)) * 0xff51afd7ed558ccd
		x ^= x >> 32
		key = key[8:]
	}
	var t uint64
	for i, b := range key {
		t |= uint64(b) << (8 * i)
	}
	x = (x ^ t) * 0xc4ceb9fe1a85ec53
	x ^= x >> 29
	x *= 0x9E3779B97F4A7C15
	return uint32(x >> 32)
}

func (h *hashMap) bucketOf(key []byte) (*bucket, uint32) {
	i := h.hash(key) & h.mask
	return &h.buckets[i], i
}

// find walks the chain; b.mu is held.
func (b *bucket) find(key []byte) *elem {
	for e := b.head; e != nil; e = e.next {
		if bytes.Equal(e.key, key) {
			return e
		}
	}
	return nil
}

// insertLocked links a new element for key; b.mu is held. E2BIG when the map
// holds max_entries elements (the preallocated freelist is empty).
func (h *hashMap) insertLocked(b *bucket, key []byte) (*elem, error) {
	if h.count.Add(1) > h.max {
		h.count.Add(-1)
		return nil, linuxerr.E2BIG
	}
	n := h.ew
	if h.percpu {
		n *= h.ncpu
	}
	e := &elem{key: append([]byte(nil), key...), val: newWords(n), next: b.head}
	b.head = e
	return e, nil
}

func (h *hashMap) unlinkLocked(b *bucket, key []byte) bool {
	for pp := &b.head; *pp != nil; pp = &(*pp).next {
		if bytes.Equal((*pp).key, key) {
			*pp = (*pp).next
			h.count.Add(-1)
			return true
		}
	}
	return false
}

func (h *hashMap) slot(e *elem, cpu int) []uint64 {
	if !h.percpu {
		return e.val
	}
	return e.val[cpu*h.ew : (cpu+1)*h.ew]
}

func (h *hashMap) checkKey(key []byte) error {
	if len(key) != int(h.spec.KeySize) {
		return linuxerr.EINVAL
	}
	return nil
}

func (h *hashMap) Lookup(key, value []byte, flags uint64) error {
	// BPF_F_LOCK: no spin lock in the value. Anything else is unknown.
	if flags != 0 || h.checkKey(key) != nil || len(value) != int(h.ValueSizeUser()) {
		return linuxerr.EINVAL
	}
	b, _ := h.bucketOf(key)
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.find(key)
	if e == nil {
		return linuxerr.ENOENT
	}
	if !h.percpu {
		loadValue(value, e.val)
		return nil
	}
	w := h.ew * 8
	for c := 0; c < h.ncpu; c++ {
		loadValue(value[c*w:(c+1)*w], h.slot(e, c))
	}
	return nil
}

// store writes value into e. user: value is the userspace layout, written to
// every CPU's slot; otherwise it is ValueSize bytes for cpu's slot. Only
// ValueSize bytes of a slot are written, as copy_map_value does.
func (h *hashMap) store(e *elem, value []byte, user bool, cpu int) {
	vs := int(h.spec.ValueSize)
	switch {
	case !h.percpu:
		storeValue(e.val, value)
	case user:
		w := h.ew * 8
		for c := 0; c < h.ncpu; c++ {
			storeValue(h.slot(e, c), value[c*w:c*w+vs])
		}
	default:
		storeValue(h.slot(e, cpu), value)
	}
}

func (h *hashMap) update(key, value []byte, flags uint64, user bool, cpu int) error {
	if !updateFlagsOK(flags) {
		return linuxerr.EINVAL
	}
	want := int(h.spec.ValueSize)
	if user {
		want = int(h.ValueSizeUser())
	}
	if h.checkKey(key) != nil || len(value) != want || (!user && h.percpu && (cpu < 0 || cpu >= h.ncpu)) {
		return linuxerr.EINVAL
	}
	b, _ := h.bucketOf(key)
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.find(key)
	// check_flags
	if e != nil && flags == linux.BPF_NOEXIST {
		return linuxerr.EEXIST
	}
	if e == nil && flags == linux.BPF_EXIST {
		return linuxerr.ENOENT
	}
	if e == nil {
		var err error
		if e, err = h.insertLocked(b, key); err != nil {
			return err
		}
	}
	h.store(e, value, user, cpu)
	return nil
}

func (h *hashMap) Update(key, value []byte, flags uint64) error {
	return h.update(key, value, flags, true, 0)
}

func (h *hashMap) UpdateProg(key, value []byte, flags uint64, cpu int) error {
	return h.update(key, value, flags, false, cpu)
}

func (h *hashMap) Delete(key []byte) error {
	if h.checkKey(key) != nil {
		return linuxerr.EINVAL
	}
	b, _ := h.bucketOf(key)
	b.mu.Lock()
	defer b.mu.Unlock()
	if !h.unlinkLocked(b, key) {
		return linuxerr.ENOENT
	}
	return nil
}

func (h *hashMap) DeleteProg(key []byte) error { return h.Delete(key) }

func (h *hashMap) LookupProg(key []byte, cpu int) []byte {
	if len(key) != int(h.spec.KeySize) || (h.percpu && (cpu < 0 || cpu >= h.ncpu)) {
		return nil
	}
	b, _ := h.bucketOf(key)
	b.mu.Lock()
	e := b.find(key)
	b.mu.Unlock()
	if e == nil {
		return nil
	}
	return bytesOf(h.slot(e, cpu), int(h.spec.ValueSize))
}

// NextKey is htab_map_get_next_key: the next element in the chain, else the
// first element of the next non-empty bucket. A nil or unknown key starts at
// the first element.
func (h *hashMap) NextKey(key, next []byte) error {
	if len(next) != int(h.spec.KeySize) || (key != nil && h.checkKey(key) != nil) {
		return linuxerr.EINVAL
	}
	i := uint32(0)
	if key != nil {
		b, idx := h.bucketOf(key)
		b.mu.Lock()
		e := b.find(key)
		if e != nil && e.next != nil {
			copy(next, e.next.key)
			b.mu.Unlock()
			return nil
		}
		b.mu.Unlock()
		if e != nil {
			i = idx + 1
		}
	}
	for ; uint64(i) < uint64(len(h.buckets)); i++ {
		b := &h.buckets[i]
		b.mu.Lock()
		if b.head != nil {
			copy(next, b.head.key)
			b.mu.Unlock()
			return nil
		}
		b.mu.Unlock()
	}
	return linuxerr.ENOENT
}
