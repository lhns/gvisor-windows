// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

package pgalloc

import (
	"io"
	"testing"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sync"
)

// fakeCharger is a MemCgCharger with a flat per-cgroup limit.
type fakeCharger struct {
	mu    sync.Mutex
	used  map[uint32]uint64
	limit uint64 // 0: none
}

func (c *fakeCharger) TryCharge(id uint32, n uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.limit != 0 && c.used[id]+n > c.limit {
		return ErrMemCgLimit
	}
	c.used[id] += n
	return nil
}

func (c *fakeCharger) Uncharge(id uint32, n uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.used[id] < n {
		panic("uncharge below zero")
	}
	c.used[id] -= n
}

func (c *fakeCharger) get(id uint32) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used[id]
}

func newChargedTestFile(t *testing.T, limit uint64) (*MemoryFile, *fakeCharger) {
	t.Helper()
	f, err := NewMemoryFile(nil, MemoryFileOpts{
		DelayedEviction:         DelayedEvictionManual,
		DecommitOnDestroy:       true,
		DisableMemoryAccounting: true,
	})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(f.Destroy)
	c := &fakeCharger{used: make(map[uint32]uint64), limit: limit}
	f.SetMemCgCharger(c)
	return f, c
}

func alloc(t *testing.T, f *MemoryFile, length uint64, kind usage.MemoryKind, id uint32, mode AllocationMode) memmap.FileRange {
	t.Helper()
	fr, err := f.Allocate(length, AllocOpts{Kind: kind, MemCgID: id, Mode: mode})
	if err != nil {
		t.Fatalf("Allocate(%d, kind %v, cg %d): %v", length, kind, id, err)
	}
	return fr
}

func checkCharge(t *testing.T, c *fakeCharger, id uint32, want uint64) {
	t.Helper()
	if got := c.get(id); got != want {
		t.Fatalf("charge of cgroup %d = %d, want %d", id, got, want)
	}
}

func TestMemCgChargeBalance(t *testing.T) {
	f, c := newChargedTestFile(t, 0)
	const size = 256 << 10
	page := uint64(hostarch.PageSize)

	// Charged kinds count, page cache and cgroup 0 do not.
	anon := alloc(t, f, size, usage.Anonymous, 1, AllocateUncommitted)
	tmp := alloc(t, f, size, usage.Tmpfs, 1, AllocateAndCommit)
	cache := alloc(t, f, size, usage.PageCache, 1, AllocateUncommitted)
	none := alloc(t, f, size, usage.Anonymous, 0, AllocateUncommitted)
	checkCharge(t, c, 1, 2*size)
	checkCharge(t, c, 0, 0)

	// A page range with two references is charged until the last goes.
	f.IncRef(anon, 1)
	f.DecRef(anon)
	checkCharge(t, c, 1, 2*size)
	// Freeing part of a range uncharges that part.
	f.DecRef(memmap.FileRange{Start: anon.Start, End: anon.Start + page})
	checkCharge(t, c, 1, 2*size-page)
	f.DecRef(memmap.FileRange{Start: anon.Start + page, End: anon.End})
	checkCharge(t, c, 1, size)

	// Waste pages are charged to no one; recycling them for another cgroup
	// charges only that cgroup.
	recycled := alloc(t, f, size, usage.Anonymous, 2, AllocateAndCommit)
	checkCharge(t, c, 1, size)
	checkCharge(t, c, 2, size)
	// ... and for the same cgroup again.
	f.DecRef(recycled)
	checkCharge(t, c, 2, 0)
	again := alloc(t, f, size, usage.Tmpfs, 1, AllocateAndCommit)
	checkCharge(t, c, 1, 2*size)

	for _, fr := range []memmap.FileRange{tmp, cache, none, again} {
		f.DecRef(fr)
	}
	checkCharge(t, c, 1, 0)
	checkCharge(t, c, 2, 0)
}

func TestMemCgChargeLimit(t *testing.T) {
	const size = 64 << 10
	f, c := newChargedTestFile(t, 2*size)

	a := alloc(t, f, size, usage.Anonymous, 1, AllocateUncommitted)
	b := alloc(t, f, size, usage.Anonymous, 1, AllocateUncommitted)
	if fr, err := f.Allocate(size, AllocOpts{Kind: usage.Anonymous, MemCgID: 1}); err != ErrMemCgLimit || fr.Length() != 0 {
		t.Fatalf("Allocate over the limit = %v, %v; want ErrMemCgLimit", fr, err)
	}
	checkCharge(t, c, 1, 2*size)

	// The limit is per cgroup, and page cache is not limited.
	other := alloc(t, f, size, usage.Anonymous, 2, AllocateUncommitted)
	cache := alloc(t, f, 4*size, usage.PageCache, 1, AllocateUncommitted)

	// Freeing makes room again.
	f.DecRef(a)
	again := alloc(t, f, size, usage.Anonymous, 1, AllocateUncommitted)
	for _, fr := range []memmap.FileRange{b, again, other, cache} {
		f.DecRef(fr)
	}
	checkCharge(t, c, 1, 0)
	checkCharge(t, c, 2, 0)
}

func TestMemCgChargeReaderFuncShortRead(t *testing.T) {
	// An allocation that is filled only partly gives back the unused tail.
	f, c := newChargedTestFile(t, 0)
	const size = 64 << 10
	fr, err := f.Allocate(size, AllocOpts{
		Kind:    usage.Tmpfs,
		MemCgID: 3,
		Mode:    AllocateAndWritePopulate,
		ReaderFunc: func(dsts safemem.BlockSeq) (uint64, error) {
			return uint64(hostarch.PageSize), io.EOF
		},
	})
	if err != io.EOF {
		t.Fatalf("Allocate = %v, %v; want io.EOF", fr, err)
	}
	if fr.Length() != uint64(hostarch.PageSize) {
		t.Fatalf("Allocate returned %v, want one page", fr)
	}
	checkCharge(t, c, 3, uint64(hostarch.PageSize))
	f.DecRef(fr)
	checkCharge(t, c, 3, 0)
}
