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

// Package maps implements the eBPF map types of ADR 0079: HASH, PERCPU_HASH,
// ARRAY, PERCPU_ARRAY, DEVMAP_HASH and RINGBUF.
//
// The package does not depend on the Sentry. The Sentry side (fds, refcounts,
// IDs, bpffs, the memory cap, the ring buffer's memory-file pages) lives in
// pkg/sentry and reaches maps only through this interface. Errors are
// linuxerr values with the errno Linux returns.
//
// Follows include/linux/bpf.h (struct bpf_map_ops) and kernel/bpf/syscall.c
// (map_create, map_*_elem) at Linux a79543c1.
package maps

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/safemem"
)

// Spec is what MAP_CREATE asks for, after the syscall layer has rejected the
// attributes no supported type accepts (BTF, map_ifindex, inner_map_fd).
type Spec struct {
	Type       linux.BPFMapType
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	// Flags is map_flags as requested. Info reports Map.Flags() instead,
	// which may add kernel-set flags (DEVMAP_HASH adds BPF_F_RDONLY_PROG).
	Flags    uint32
	NumaNode uint32
	Name     [linux.BPF_OBJ_NAME_LEN]byte
}

// Env is what a map needs from its owner (the Sentry) at creation.
type Env struct {
	// NCPU is the number of possible CPUs the sandbox reports in
	// /sys/devices/system/cpu/possible. It sizes per-CPU values: userspace
	// sees NCPU * round_up(ValueSize, 8) bytes.
	NCPU int

	// Charge charges n bytes to the sandbox's eBPF memory cap (64 MiB). A
	// map calls it with its full (preallocated) size before it allocates
	// anything, so an oversized map never allocates; Charge returns ENOMEM
	// above the cap. Uncharge returns the bytes; Release calls it. The owner
	// also counts the bytes in the sandbox's memory usage, except for
	// RINGBUF, whose pages the memory file already counts.
	Charge   func(n uint64) error
	Uncharge func(n uint64)

	// AllocRingbuf allocates the shared memory of a ring buffer whose data
	// area is dataSize bytes (Spec.MaxEntries). Only RINGBUF uses it.
	AllocRingbuf func(dataSize uint64) (RingbufMemory, error)

	// NetDevExists reports whether the sandbox's network stack has a device
	// with this ifindex. Only DEVMAP_HASH uses it (userspace updates); nil
	// means no device exists.
	NetDevExists func(ifindex int32) bool
}

// Map is the syscall-side view of a map. Buffers use the userspace layout:
// key is KeySize bytes; value is ValueSize bytes, or NCPU*round_up(ValueSize,
// 8) for per-CPU maps. Callers pass buffers of exactly that size.
//
// All methods are safe for concurrent use with each other and with ProgMap
// methods.
type Map interface {
	// Spec returns the creation attributes.
	Spec() Spec

	// Flags returns map_flags as BPF_OBJ_GET_INFO_BY_FD reports them.
	Flags() uint32

	// ValueSizeUser returns the size of the userspace value buffer.
	ValueSizeUser() uint32

	// Lookup copies the value for key into value (BPF_MAP_LOOKUP_ELEM).
	// flags is the attr's flags (BPF_F_LOCK is rejected as without a spin
	// lock in the value).
	Lookup(key, value []byte, flags uint64) error

	// Update stores value for key with BPF_ANY, BPF_NOEXIST or BPF_EXIST
	// (BPF_MAP_UPDATE_ELEM).
	Update(key, value []byte, flags uint64) error

	// Delete removes key (BPF_MAP_DELETE_ELEM).
	Delete(key []byte) error

	// NextKey writes the key after key into next, or the first key if key
	// is nil (BPF_MAP_GET_NEXT_KEY). ENOENT after the last key.
	NextKey(key, next []byte) error

	// MemoryUsage returns the bytes charged at creation.
	MemoryUsage() uint64

	// Release frees the map and uncharges its memory. The owner calls it
	// once, when the last reference (fd, pin, program) is gone. Values a
	// program still holds stay valid (the GC stands in for RCU).
	Release()
}

// ProgMap is the program-side view of a table map (HASH, PERCPU_HASH, ARRAY,
// PERCPU_ARRAY, DEVMAP_HASH), used by the bpf_map_* helpers. It runs inside
// hooks under netstack locks: it never blocks on anything but the map's own
// short internal locks, and never calls out.
type ProgMap interface {
	Map

	// LookupProg returns the value memory for key, or nil if absent. For
	// per-CPU maps it is the slot of cpu (0 <= cpu < NCPU). The slice is
	// ValueSize bytes, 8-byte aligned, and stays valid (and in place) while
	// the caller holds it, even if the element is deleted or overwritten.
	LookupProg(key []byte, cpu int) []byte

	// UpdateProg is bpf_map_update_elem from a program: per-CPU maps update
	// only cpu's slot.
	UpdateProg(key, value []byte, flags uint64, cpu int) error

	// DeleteProg is bpf_map_delete_elem from a program.
	DeleteProg(key []byte) error
}

// RingbufMemory is the shared memory of a ring buffer as mapped into the
// Sentry (memory-file pages, pgalloc MapInternal). The guest maps the same
// pages: Consumer read-write, Producer and Data read-only, Data twice back to
// back. Consumer and Producer are one page each; consumer_pos and
// producer_pos are their first 8 bytes. Data is a single copy of the data
// area (Spec.MaxEntries bytes) and may span several blocks: the ring handles
// wraparound and block boundaries itself, through safemem (the blocks need
// safecopy). Record headers are 8-byte aligned and never straddle a block.
//
// The guest can write Consumer at any time: the ring treats consumer_pos as
// hostile and never re-reads anything from shared memory to make a decision.
type RingbufMemory struct {
	Consumer safemem.Block
	Producer safemem.Block
	Data     safemem.BlockSeq

	// Release frees the memory. The ring calls it from Map.Release.
	Release func()
}

// Ringbuf is the program-side view of a RINGBUF map
// (kernel/bpf/ringbuf.c). Its Map methods give Linux's errors for the
// element commands.
type Ringbuf interface {
	Map

	// Reserve reserves a record of size bytes (bpf_ringbuf_reserve). ok is
	// false when it does not fit or size is invalid; the caller returns NULL
	// to the program.
	Reserve(size uint64) (rec RingbufRecord, ok bool)

	// Submit commits rec, or discards it if discard (bpf_ringbuf_submit and
	// bpf_ringbuf_discard, with BPF_RB_* flags). It decides whether to wake
	// readers as Linux does and, if so, calls the notify function set with
	// SetNotify; that function must not block (it sets a pending flag that
	// a notifier goroutine turns into an EPOLLIN event).
	Submit(rec RingbufRecord, discard bool, flags uint64)

	// Readable reports whether a committed record is available to the
	// consumer (EPOLLIN for the map fd).
	Readable() bool

	// SetNotify sets the wakeup function. Called once, before the map is
	// published.
	SetNotify(f func())

	// RecordRead and RecordWrite copy between buf and rec's data at off.
	// They bound-check off+len(buf) against rec.Len (EFAULT-like error
	// otherwise) and handle the wrap of the single-copy Data.
	RecordRead(rec RingbufRecord, off uint32, buf []byte) error
	RecordWrite(rec RingbufRecord, off uint32, buf []byte) error
}

// RingbufRecord is a reserved record: its data starts at Pos (a ring
// position past the 8-byte header) and is Len bytes long.
type RingbufRecord struct {
	Pos uint64
	Len uint32
}
