// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package pgalloc

import (
	"bytes"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

func newTestMemoryFile(t *testing.T) *MemoryFile {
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
	return f
}

func fillRange(t *testing.T, f *MemoryFile, fr memmap.FileRange, b byte) {
	t.Helper()
	bs, err := f.MapInternal(fr, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MapInternal(%v): %v", fr, err)
	}
	for ; !bs.IsEmpty(); bs = bs.Tail() {
		s := bs.Head().ToSlice()
		for i := range s {
			s[i] = b
		}
	}
}

func checkRange(t *testing.T, f *MemoryFile, fr memmap.FileRange, b byte) {
	t.Helper()
	bs, err := f.MapInternal(fr, hostarch.Read)
	if err != nil {
		t.Fatalf("MapInternal(%v): %v", fr, err)
	}
	for ; !bs.IsEmpty(); bs = bs.Tail() {
		s := bs.Head().ToSlice()
		for i := range s {
			if s[i] != b {
				t.Fatalf("range %v: byte %d is %#x, want %#x", fr, i, s[i], b)
			}
		}
	}
}

func TestWindowsAllocateWriteDecommit(t *testing.T) {
	f := newTestMemoryFile(t)
	const size = 1 << 20
	for _, mode := range []AllocationMode{AllocateUncommitted, AllocateCallerIndirectCommit, AllocateAndCommit, AllocateAndWritePopulate} {
		fr, err := f.Allocate(size, AllocOpts{Kind: usage.Anonymous, Mode: mode})
		if err != nil {
			t.Fatalf("Allocate(mode %v): %v", mode, err)
		}
		checkRange(t, f, fr, 0)
		fillRange(t, f, fr, 0xab)
		checkRange(t, f, fr, 0xab)
		f.Decommit(fr)
		checkRange(t, f, fr, 0)
		f.DecRef(fr)
	}
}

func TestWindowsSectionViewSeesWrites(t *testing.T) {
	f := newTestMemoryFile(t)
	fr, err := f.Allocate(4*hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	srs, err := f.Sections(fr)
	if err != nil {
		t.Fatalf("Sections(%v): %v", fr, err)
	}
	if len(srs) != 1 || srs[0].Length != fr.Length() {
		t.Fatalf("Sections(%v) = %+v", fr, srs)
	}
	sr := srs[0]
	// Views must start at the allocation granularity; map from the section
	// start and index into it.
	view, err := windows.MapViewOfFile(sr.Section, windows.FILE_MAP_READ|windows.FILE_MAP_WRITE, 0, 0, 0)
	if err != nil {
		t.Fatalf("MapViewOfFile: %v", err)
	}
	defer windows.UnmapViewOfFile(view)
	other := unsafe.Slice((*byte)(unsafe.Pointer(view+uintptr(sr.SectionOffset))), sr.Length)

	fillRange(t, f, fr, 0x5a)
	if !bytes.Equal(other, bytes.Repeat([]byte{0x5a}, len(other))) {
		t.Errorf("a second view of the section does not see writes through MapInternal")
	}
	// The second view's page is resident, so this checks that Decommit zeroes
	// pages that another view has mapped, as a stub process's view will.
	f.Decommit(fr)
	if !bytes.Equal(other, make([]byte, len(other))) {
		t.Errorf("a second view of the section does not read zeros after Decommit")
	}
	checkRange(t, f, fr, 0)
}

func TestWindowsGrowAcrossChunks(t *testing.T) {
	if testing.Short() {
		t.Skip("commits more than 1 GB")
	}
	f := newTestMemoryFile(t)
	// Fill the first chunk except for its last page, then allocate a range
	// that straddles the chunk boundary.
	first, err := f.Allocate(chunkSize-hostarch.PageSize, AllocOpts{Kind: usage.Anonymous, Mode: AllocateUncommitted})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	fr, err := f.Allocate(2*hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	if got := f.TotalSize(); got != 2*chunkSize {
		t.Fatalf("TotalSize = %#x, want %#x", got, 2*chunkSize)
	}
	if fr.Start != chunkSize-hostarch.PageSize {
		t.Fatalf("allocation at %#x does not straddle the chunk boundary", fr.Start)
	}
	if srs, err := f.Sections(fr); err != nil || len(srs) != 2 {
		n := len(srs)
		t.Fatalf("Sections returned %d ranges, want 2", n)
	}
	fillRange(t, f, fr, 0x77)
	checkRange(t, f, fr, 0x77)
	f.DecRef(fr)
	f.DecRef(first)
}

func TestWindowsTotalUsage(t *testing.T) {
	f := newTestMemoryFile(t)
	fr, err := f.Allocate(64*hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	fillRange(t, f, fr, 1)
	got, err := f.TotalUsage()
	if err != nil {
		t.Fatalf("TotalUsage: %v", err)
	}
	if got < fr.Length() {
		t.Errorf("TotalUsage = %d after touching %d bytes", got, fr.Length())
	}
}

// TestWindowsEvictedCacheReturnsSections: page cache freed after eviction goes
// back to Windows whole extent by whole extent, and an extent that another
// allocation shares stays (what limits how much of the cache a quiet engine
// returns).
func TestWindowsEvictedCacheReturnsSections(t *testing.T) {
	f := newTestMemoryFile(t)
	const n = 8 // extents
	var cache []memmap.FileRange
	for i := 0; i < n; i++ {
		fr, err := f.Allocate(extentSize, AllocOpts{Kind: usage.PageCache, Mode: AllocateAndWritePopulate})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		fillRange(t, f, fr, 0xcd)
		cache = append(cache, fr)
	}
	if got := f.PageCacheBytes(); got != n*extentSize {
		t.Fatalf("PageCacheBytes = %d, want %d", got, n*extentSize)
	}
	// A page of extent 3 is still referenced (a mapped page, say) when the
	// rest of the cache is freed.
	keep := memmap.FileRange{Start: cache[3].Start, End: cache[3].Start + hostarch.PageSize}
	f.IncRef(keep, 0)

	released := ExtentsReleased()
	for _, fr := range cache {
		f.DecRef(fr)
	}
	if !f.WaitForRelease(30 * time.Second) {
		t.Fatal("the releaser did not finish within 30 s")
	}
	if got := f.PageCacheBytes(); got != hostarch.PageSize {
		t.Errorf("PageCacheBytes = %d, want the one page kept", got)
	}
	// Extents 0-2 and 4-7 are released; extent 3 holds the page kept.
	if got := ExtentsReleased() - released; got != n-1 {
		t.Errorf("%d extents released, want %d (one is shared with a live page)", got, n-1)
	}
	f.DecRef(keep)
	if !f.WaitForRelease(30 * time.Second) {
		t.Fatal("the releaser did not finish within 30 s")
	}
	if got := ExtentsReleased() - released; got != n {
		t.Errorf("%d extents released after the last page, want %d", got, n)
	}
}

// TestWindowsExtentFreedInTwoPasses: an extent whose pages are freed in two
// separate releases (the cache is evicted segment by segment while the
// releaser runs) still goes back to Windows once the last page is free.
func TestWindowsExtentFreedInTwoPasses(t *testing.T) {
	f := newTestMemoryFile(t)
	var halves [2]memmap.FileRange
	for i := range halves {
		fr, err := f.Allocate(extentSize/2, AllocOpts{Kind: usage.PageCache, Mode: AllocateAndWritePopulate})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		fillRange(t, f, fr, 0xee)
		halves[i] = fr
	}
	if halves[0].Start>>extentShift != halves[1].Start>>extentShift {
		t.Skipf("the halves %v and %v are not in one extent", halves[0], halves[1])
	}
	released := ExtentsReleased()
	f.DecRef(halves[0])
	if !f.WaitForRelease(30 * time.Second) {
		t.Fatal("the releaser did not finish within 30 s")
	}
	if got := ExtentsReleased() - released; got != 0 {
		t.Fatalf("%d extents released with half of one still in use", got)
	}
	f.DecRef(halves[1])
	if !f.WaitForRelease(30 * time.Second) {
		t.Fatal("the releaser did not finish within 30 s")
	}
	if got := ExtentsReleased() - released; got != 1 {
		t.Errorf("%d extents released after the second half, want 1", got)
	}
}

// TestWindowsUsageDoesNotBackReleasedExtents: measuring the memory usage (a
// read of /proc/meminfo) never creates an extent section. An extent released
// under an allocated range read as committed memory again, and with the host out
// of commit the creation panicked the engine (cleanstorm 51129860294 native:
// "cannot back ... of the MemoryFile with memory" in updateUsageLocked).
func TestWindowsUsageDoesNotBackReleasedExtents(t *testing.T) {
	f := newTestMemoryFile(t)
	fr, err := f.Allocate(2*extentSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	fillRange(t, f, fr, 1)
	f.Decommit(fr)       // (no longer known committed: the usage scan looks at it)
	f.decommit(fr, true) // (and its extents released while it is allocated)
	// Memory in use that the file does not know is committed, so that the scan runs.
	other, err := f.Allocate(extentSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	fillRange(t, f, other, 2)
	f.Decommit(other)
	fillRange(t, f, other, 3)
	defer f.DecRef(other)
	TestCreateExtentFail = func(uint64) bool { return true }
	defer func() { TestCreateExtentFail = nil }()
	created := extentsCreated.Load()
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("UpdateUsage panicked: %v", r)
			}
		}()
		if err := f.UpdateUsage(nil); err != nil {
			t.Fatalf("UpdateUsage: %v", err)
		}
	}()
	if n := extentsCreated.Load() - created; n != 0 {
		t.Errorf("UpdateUsage created %d extent sections", n)
	}
	TestCreateExtentFail = nil
	f.DecRef(fr)
}
