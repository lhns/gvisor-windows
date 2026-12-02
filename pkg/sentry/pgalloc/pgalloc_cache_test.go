// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

package pgalloc

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sync"
)

func checkCache(t *testing.T, f *MemoryFile, want uint64) {
	t.Helper()
	if got := f.PageCacheBytes(); got != want {
		t.Fatalf("PageCacheBytes = %d, want %d", got, want)
	}
}

// TestPageCacheBytesBalance: only PageCache pages count, from Allocate until
// they become waste, however they are freed.
func TestPageCacheBytesBalance(t *testing.T) {
	f, _ := newChargedTestFile(t, 0)
	const pg = uint64(hostarch.PageSize)
	cache := alloc(t, f, 16*pg, usage.PageCache, 0, AllocateUncommitted)
	checkCache(t, f, 16*pg)
	anon := alloc(t, f, 8*pg, usage.Anonymous, 0, AllocateUncommitted)
	checkCache(t, f, 16*pg)

	// A second reference keeps the pages counted; the last one removes them.
	f.IncRef(cache, 0)
	f.DecRef(cache)
	checkCache(t, f, 16*pg)
	// Part of a range, then the rest.
	f.DecRef(memmap.FileRange{Start: cache.Start, End: cache.Start + 4*pg})
	checkCache(t, f, 12*pg)
	f.DecRef(memmap.FileRange{Start: cache.Start + 4*pg, End: cache.End})
	checkCache(t, f, 0)
	f.DecRef(anon)
	checkCache(t, f, 0)

	// Recycled waste pages are counted for their new owner only.
	again := alloc(t, f, 16*pg, usage.PageCache, 0, AllocateUncommitted)
	checkCache(t, f, 16*pg)
	f.DecRef(again)
	checkCache(t, f, 0)
}

// cacheUser is an EvictableMemoryUser that frees the page cache it holds.
type cacheUser struct {
	f      *MemoryFile
	mu     sync.Mutex
	frs    []memmap.FileRange
	evicts int
}

func (u *cacheUser) Evict(ctx context.Context, er EvictableRange) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.evicts++
	for _, fr := range u.frs {
		u.f.DecRef(fr)
	}
	u.frs = nil
}

// TestPageCacheMaxStartsEvictions: passing the bound starts evictions, and not
// before.
func TestPageCacheMaxStartsEvictions(t *testing.T) {
	f, _ := newChargedTestFile(t, 0)
	const pg = uint64(hostarch.PageSize)
	f.SetPageCacheMax(32 * pg)
	u := &cacheUser{f: f}
	add := func(n uint64) {
		fr := alloc(t, f, n*pg, usage.PageCache, 0, AllocateUncommitted)
		u.mu.Lock()
		u.frs = append(u.frs, fr)
		u.mu.Unlock()
		f.MarkEvictable(u, EvictableRange{Start: fr.Start, End: fr.End})
	}
	add(16)
	add(16) // exactly at the bound
	time.Sleep(100 * time.Millisecond)
	f.WaitForEvictions()
	u.mu.Lock()
	if u.evicts != 0 {
		t.Fatalf("evicted %d times at the bound, want 0", u.evicts)
	}
	u.mu.Unlock()

	add(1) // past it
	deadline := time.Now().Add(10 * time.Second)
	for {
		u.mu.Lock()
		n := u.evicts
		u.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no eviction 10 s after passing the bound (page cache %d bytes)", f.PageCacheBytes())
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.WaitForEvictions()
	// (The eviction may run before the page that crossed the bound is registered.)
	if got := f.PageCacheBytes(); got > pg {
		t.Errorf("page cache is %d bytes after the eviction, want at most one page", got)
	}
}
