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

// Package rangealloc keeps track of the buffers carved out of a binder
// process's receive mapping.
//
// Ported from Linux drivers/android/binder/range_alloc/mod.rs and tree.rs
// (mainline a79543c1); see also binder_alloc.c (v7.0), which has the same
// semantics with different bookkeeping. The Rust driver keeps a small array
// implementation for the first few buffers and switches to a tree later; both
// exist only to avoid allocating under a spinlock (hence its ReserveNewNeedAlloc
// dance). Go has no such rule, so this package is the tree's semantics only:
// one implementation, best fit by size, free ranges merged on release.
//
// The allocator is generic over the data T stored with each committed
// allocation (the core stores the buffer's transaction state there). A zero T
// means "no data", as Rust's None.
//
// Lifecycle of a buffer, as the core drives it:
//
//	ReserveNew          free -> reserved   (picks the offset)
//	ReservationCommit   reserved -> allocated, storing data
//	ReserveExisting     allocated -> reserved, returning the data (the buffer
//	                    is being freed by the guest, BC_FREE_BUFFER)
//	ReservationAbort    reserved -> free   (the buffer's pages may now go)
//
// Offsets and sizes are bytes relative to the start of the mapping. All errors
// are the package's sentinel errors; the core maps them to errnos (ErrNoSpace
// ENOSPC, ErrInvalid EINVAL, ErrNotFound ENOENT, ErrPermission EPERM).
//
// Allocator is not safe for concurrent use: the core calls it under the
// process's inner lock, as Rust does.
package rangealloc

import (
	"errors"

	"github.com/google/btree"
)

// PageSize is the page size FreedRange is expressed in.
const PageSize = 4096

var (
	// ErrNoSpace is ENOSPC: no free range is large enough, or the oneway
	// (async) space is exhausted.
	ErrNoSpace = errors.New("rangealloc: no space")
	// ErrInvalid is EINVAL: the offset is not the start of a buffer, the
	// buffer is free, or the size is zero.
	ErrInvalid = errors.New("rangealloc: invalid argument")
	// ErrNotFound is ENOENT: no buffer in the required state at the offset.
	ErrNotFound = errors.New("rangealloc: no such buffer")
	// ErrPermission is EPERM: the buffer is allocated, not reserved.
	ErrPermission = errors.New("rangealloc: buffer is allocated")
)

type state uint8

const (
	free state = iota
	reserved
	allocated
)

// desc describes one range: free, reserved or allocated. Free ranges are
// merged, so two free ranges are never adjacent.
type desc[T any] struct {
	offset, size uint64
	state        state
	// The fields below are meaningful only when state != free.
	debugID uint64
	oneway  bool
	pid     int32
	data    T // only when allocated
}

// freeKey orders free ranges by size, then offset, to find the best fit.
type freeKey struct{ size, offset uint64 }

// Allocator manages one process's receive buffer.
type Allocator[T any] struct {
	// tree holds every range, free or not, ordered by offset, covering
	// [0, size) without gaps.
	tree *btree.BTreeG[*desc[T]]
	// freeTree has one entry per free range in tree.
	freeTree        *btree.BTreeG[freeKey]
	size            uint64
	freeOnewaySpace uint64
}

// New returns an Allocator for a buffer of size bytes: all free, with half of
// it available to oneway transactions.
func New[T any](size uint64) *Allocator[T] {
	a := &Allocator[T]{
		tree:            btree.NewG(8, func(x, y *desc[T]) bool { return x.offset < y.offset }),
		freeTree:        btree.NewG(8, func(x, y freeKey) bool { return x.size < y.size || (x.size == y.size && x.offset < y.offset) }),
		size:            size,
		freeOnewaySpace: size / 2,
	}
	if size > 0 {
		a.addFree(0, size)
	}
	return a
}

func (a *Allocator[T]) addFree(offset, size uint64) *desc[T] {
	d := &desc[T]{offset: offset, size: size}
	a.tree.ReplaceOrInsert(d)
	a.freeTree.ReplaceOrInsert(freeKey{size, offset})
	return d
}

// TotalSize returns the size the allocator was created with.
func (a *Allocator[T]) TotalSize() uint64 { return a.size }

// FreeOnewaySpace returns the bytes still available to oneway buffers.
func (a *Allocator[T]) FreeOnewaySpace() uint64 { return a.freeOnewaySpace }

// CountBuffers returns the number of reserved and allocated buffers.
func (a *Allocator[T]) CountBuffers() int {
	n := 0
	a.tree.Ascend(func(d *desc[T]) bool {
		if d.state != free {
			n++
		}
		return true
	})
	return n
}

// ReserveArgs are the arguments of ReserveNew.
type ReserveArgs struct {
	// Size is the buffer size in bytes; the core aligns it first. Must not
	// be zero.
	Size uint64
	// IsOneway marks an async transaction's buffer: it counts against the
	// oneway space and the spam detection.
	IsOneway bool
	// DebugID identifies the transaction in logs; returned by ReserveExisting.
	DebugID uint64
	// PID is the sender's pid (as seen by the receiver's pid namespace), used
	// by the spam detection.
	PID int32
}

// ReserveResult is the result of ReserveNew.
type ReserveResult struct {
	// Offset is where the buffer starts.
	Offset uint64
	// OnewaySpamDetected is true when a oneway buffer was reserved while the
	// oneway space is low and the sender holds a large share of it
	// (BR_ONEWAY_SPAM_SUSPECT, if the transaction asked for it).
	OnewaySpamDetected bool
}

// ReserveNew reserves a buffer using the smallest free range that is large
// enough (lowest offset on ties). It returns ErrNoSpace if there is none, or
// if a oneway buffer would exceed the oneway space (half of the total).
func (a *Allocator[T]) ReserveNew(args ReserveArgs) (ReserveResult, error) {
	if args.Size == 0 {
		return ReserveResult{}, ErrInvalid
	}
	newOnewaySpace := a.freeOnewaySpace
	if args.IsOneway {
		if args.Size > newOnewaySpace {
			return ReserveResult{}, ErrNoSpace
		}
		newOnewaySpace -= args.Size
	}

	var key freeKey
	found := false
	a.freeTree.AscendGreaterOrEqual(freeKey{size: args.Size}, func(k freeKey) bool {
		key, found = k, true
		return false
	})
	if !found {
		return ReserveResult{}, ErrNoSpace
	}
	d, _ := a.tree.Get(&desc[T]{offset: key.offset})
	a.freeTree.Delete(key)
	if d.size != args.Size {
		a.addFree(d.offset+args.Size, d.size-args.Size)
	}
	d.size = args.Size
	d.state = reserved
	d.debugID = args.DebugID
	d.oneway = args.IsOneway
	d.pid = args.PID
	a.freeOnewaySpace = newOnewaySpace

	// Start detecting spammers once less than 20% of the async space (less
	// than 10% of the total) is left. Short-circuits so the scan only runs
	// then.
	spam := args.IsOneway && newOnewaySpace < a.size/10 && a.lowOnewaySpace(args.PID)
	return ReserveResult{Offset: d.offset, OnewaySpamDetected: spam}, nil
}

// lowOnewaySpace reports whether the caller holds more than 50 oneway buffers
// or more than 50% of the async space (25% of the total). Called only once the
// oneway space is low: whoever caused it is likely to send again and be caught.
func (a *Allocator[T]) lowOnewaySpace(pid int32) bool {
	var total, n uint64
	a.tree.Ascend(func(d *desc[T]) bool {
		if d.state != free && d.oneway && d.pid == pid {
			total += d.size
			n++
		}
		return true
	})
	return n > 50 || total > a.size/4
}

// FreedRange is a range of whole pages [StartPage, EndPage) that no buffer
// uses any more, so the core may stop using them.
type FreedRange struct {
	StartPage, EndPage uint64
}

// ReservationAbort frees the reserved buffer at offset, merging it with free
// neighbours, and returns the pages that became unused. ErrInvalid if offset
// is not the start of a buffer or the buffer is free, ErrPermission if it is
// allocated (not reserved).
func (a *Allocator[T]) ReservationAbort(offset uint64) (FreedRange, error) {
	d, ok := a.tree.Get(&desc[T]{offset: offset})
	if !ok || d.state == free {
		return FreedRange{}, ErrInvalid
	}
	if d.state == allocated {
		return FreedRange{}, ErrPermission
	}
	if d.oneway {
		a.freeOnewaySpace += d.size
	}

	size := d.size
	// Pages entirely inside the buffer are free for sure.
	freed := FreedRange{
		StartPage: (offset + PageSize - 1) / PageSize,
		EndPage:   (offset + size) / PageSize,
	}
	// How large a free neighbour must be to free one more page at each end.
	nextNeeded, prevNeeded := ^uint64(0), ^uint64(0)
	if r := (offset + size) % PageSize; r != 0 {
		nextNeeded = PageSize - r
	}
	if r := offset % PageSize; r != 0 {
		prevNeeded = r
	}

	// Merge the next range into this one if it is free.
	if next := a.neighbor(offset+size, true); next != nil && next.state == free {
		if next.size >= nextNeeded {
			freed.EndPage++
		}
		a.freeTree.Delete(freeKey{next.size, next.offset})
		a.tree.Delete(next)
		size += next.size
	}
	// Merge this range into the previous one if it is free.
	if offset > 0 {
		if prev := a.neighbor(offset-1, false); prev != nil && prev.state == free {
			if prev.size >= prevNeeded {
				freed.StartPage--
			}
			a.freeTree.Delete(freeKey{prev.size, prev.offset})
			a.tree.Delete(d)
			offset = prev.offset
			size += prev.size
			d = prev
		}
	}
	*d = desc[T]{offset: offset, size: size, state: free}
	a.freeTree.ReplaceOrInsert(freeKey{size, offset})
	return freed, nil
}

// neighbor returns the range starting at pos (forward) or containing pos
// (backward), or nil.
func (a *Allocator[T]) neighbor(pos uint64, forward bool) *desc[T] {
	var r *desc[T]
	if forward {
		a.tree.AscendGreaterOrEqual(&desc[T]{offset: pos}, func(d *desc[T]) bool {
			r = d
			return false
		})
	} else {
		a.tree.DescendLessOrEqual(&desc[T]{offset: pos}, func(d *desc[T]) bool {
			r = d
			return false
		})
	}
	return r
}

// ReservationCommit turns the reserved buffer at offset into an allocated one
// holding data. ErrNotFound if there is no reserved buffer at offset.
func (a *Allocator[T]) ReservationCommit(offset uint64, data T) error {
	d, ok := a.tree.Get(&desc[T]{offset: offset})
	if !ok || d.state != reserved {
		return ErrNotFound
	}
	d.state = allocated
	d.data = data
	return nil
}

// ReserveExisting takes the allocated buffer at offset back to reserved (the
// guest is freeing it) and returns its size, debug ID and data. ErrNotFound if
// there is no allocated buffer at offset.
func (a *Allocator[T]) ReserveExisting(offset uint64) (size, debugID uint64, data T, err error) {
	d, ok := a.tree.Get(&desc[T]{offset: offset})
	if !ok || d.state != allocated {
		return 0, 0, data, ErrNotFound
	}
	data = d.data
	var zero T
	d.data = zero
	d.state = reserved
	return d.size, d.debugID, data, nil
}

// TakeForEach calls fn for every allocated buffer in offset order, handing it
// the buffer's data and clearing it from the allocator. Used only at teardown;
// the allocator must not be used afterwards.
func (a *Allocator[T]) TakeForEach(fn func(offset, size, debugID uint64, data T)) {
	a.tree.Ascend(func(d *desc[T]) bool {
		if d.state == allocated {
			data := d.data
			var zero T
			d.data = zero
			fn(d.offset, d.size, d.debugID, data)
		}
		return true
	})
}
