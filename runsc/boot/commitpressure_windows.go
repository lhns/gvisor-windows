// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package boot

import (
	"os"
	"strconv"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/log"
)

// Under an exec storm the Sentry holds hundreds of MB of free Go heap it does
// not return (the idle release waits for a quiet Sentry), while the host's commit
// runs out and the next allocation kills runsc (VirtualAlloc errno 1455; node
// platform-stub-commit-per-process, cleanstorm 50819343853: 0.6 to 1.1 GB free
// heap held at the cleanup peak). So while the system commit headroom is low the
// free heap goes back to Windows, busy or not, at most every commitLowGap.
const (
	commitLowTick    = time.Second
	commitLowGap     = 5 * time.Second
	commitLowMinFree = 64 << 20  // free heap worth a release
	commitLowGarbage = 256 << 20 // or allocated since the last release (garbage the release collects)
)

// commitLowMark is the headroom under which the heap is released: RUNSC_COMMIT_LOW_MB
// (0: off), by default an eighth of the commit limit, at least 1 GiB.
func commitLowMark(limit uint64) uint64 {
	if v, ok := os.LookupEnv("RUNSC_COMMIT_LOW_MB"); ok {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			return n << 20
		}
	}
	return max(limit/8, 1<<30)
}

// commitHeadroom returns the system commit still available and the commit limit
// (0, 0 if unknown).
func commitHeadroom() (avail, limit uint64) {
	var m struct {
		length, load                         uint32
		totalPhys, availPhys, totalPageFile  uint64
		availPageFile, totalVirtual, availVA uint64
		availExtendedVirtual                 uint64
	}
	m.length = uint32(unsafe.Sizeof(m))
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); r == 0 {
		return 0, 0
	}
	return m.availPageFile, m.totalPageFile
}

var procGlobalMemoryStatusEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")

var commitLowReleases, commitLowReleasedMB atomic.Uint64

// CommitLowReleases returns how often the free heap went back to Windows because
// the system commit headroom was low, and how much (MB, the free heap before each).
func CommitLowReleases() (n, mb uint64) {
	return commitLowReleases.Load(), commitLowReleasedMB.Load()
}

// CommitLowState returns what the low-commit release sees now: the available
// commit, the limit and the mark (memdump).
func CommitLowState() (avail, limit, mark uint64) {
	avail, limit = commitHeadroom()
	return avail, limit, commitLowMark(limit)
}

// releaseHeapOnLowCommit starts the release of the free heap when the system
// commit headroom is low.
func (l *Loader) releaseHeapOnLowCommit() {
	if _, limit := commitHeadroom(); limit == 0 || commitLowMark(limit) == 0 {
		return
	}
	t := time.NewTicker(commitLowTick)
	go commitLowLoop(func() bool { <-t.C; return true }, commitHeadroom, heapSample, l.freeOSMemory, time.Now)
}

// commitLowLoop checks the headroom at each tick (until tick returns false) and,
// while it is under the mark, releases the free heap if there is enough of it or
// enough was allocated since the last release, at most every commitLowGap.
func commitLowLoop(tick func() bool, headroom func() (avail, limit uint64), sample func() (allocs, free uint64), release func(), now func() time.Time) {
	var last time.Time
	var lastAllocs uint64
	for tick() {
		avail, limit := headroom()
		if limit == 0 || avail >= commitLowMark(limit) {
			continue
		}
		t := now()
		if !last.IsZero() && t.Sub(last) < commitLowGap {
			continue
		}
		allocs, free := sample()
		if free < commitLowMinFree && allocs-lastAllocs < commitLowGarbage {
			continue
		}
		release()
		last = t
		lastAllocs, _ = sample()
		commitLowReleases.Add(1)
		commitLowReleasedMB.Add(free >> 20)
		a, _ := headroom()
		log.Warningf("system commit headroom low (%d MB of %d): free heap returned to Windows (%d MB free before; headroom now %d MB)", avail>>20, limit>>20, free>>20, a>>20)
	}
}
