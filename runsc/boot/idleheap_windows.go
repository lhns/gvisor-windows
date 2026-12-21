// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package boot

import (
	"os"
	"runtime"
	"runtime/metrics"
	"strconv"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/log"
)

// The Go runtime keeps freed heap and returns it to Windows over minutes, so an
// engine that has run containers holds hundreds of MB it no longer uses
// (docs/results/1v-engine-memory.md, 3h-idle-memory.md). Once the Sentry has
// been quiet for idleHeapQuiet windows in a row, the free heap goes back to
// Windows, if there is at least idleHeapMin of it; then not again until a busy
// window has passed.
//
// Quiet is measured by allocation, not by the kernel's idle state: an engine's
// guest programs wake several times a second (podman's timers), so the kernel
// is never idle for long (Kernel.WaitForIdle does not return), while the Sentry
// allocates under 1 MB/s at rest and hundreds of MB/s while containers run.
const (
	idleHeapMin       = 32 << 20
	idleHeapQuietRate = 1 << 20 // bytes allocated per second, at most, in a quiet window
	idleHeapQuiet     = 2       // windows
)

// idleHeapWindow is RUNSC_IDLE_HEAP_RELEASE (seconds, 0: off), 5 s by default.
func idleHeapWindow() time.Duration {
	if v, ok := os.LookupEnv("RUNSC_IDLE_HEAP_RELEASE"); ok {
		if n, err := strconv.ParseFloat(v, 64); err == nil {
			return time.Duration(n * float64(time.Second))
		}
	}
	return 5 * time.Second
}

var idleHeapReleases, idleHeapReleasedMB atomic.Uint64

// IdleHeapReleases returns how often the free heap went back to Windows when
// the Sentry was quiet, and how much (MB, the free heap held before each).
func IdleHeapReleases() (n, mb uint64) {
	return idleHeapReleases.Load(), idleHeapReleasedMB.Load()
}

// ReleaseHeapWhenIdle starts returning the free heap, and evicting the file
// cache (gvisor-windows ADR 0038), after each busy period.
// It also starts the release when the system commit headroom is low
// (commitpressure_windows.go).
func (l *Loader) ReleaseHeapWhenIdle() {
	l.releaseHeapOnLowCommit()
	d := idleHeapWindow()
	if d <= 0 {
		return
	}
	t := time.NewTicker(d)
	// The free heap counts only what a collection has freed: a quiet Sentry may not
	// have collected since its busy period (the next GC far above the heap), and its
	// garbage then looks live and nothing is released. Collect once, with the
	// eviction, before judging (the free heap of a rewrite-mode engine stayed at
	// 0 MB while 270 MB were garbage, appmem 50205419678).
	evict := func() {
		l.evictFileCache()
		runtime.GC()
	}
	go idleHeapLoop(func() bool { <-t.C; return true }, heapSample, evict, l.freeOSMemory, uint64(d.Seconds()*idleHeapQuietRate))
}

// The file cache (gofer pages the guest read) is evicted when the Sentry is
// quiet, if at least fileCacheEvictMin of it is held: its pages are committed
// host memory that nothing else gives back (docs/adr/0038).
const fileCacheEvictMin = 16 << 20

var fileCacheEvictions, fileCacheEvictedMB atomic.Uint64

// FileCacheEvictions returns how often the file cache was evicted when the
// Sentry was quiet, and how much (MB, the cache held before each).
func FileCacheEvictions() (n, mb uint64) {
	return fileCacheEvictions.Load(), fileCacheEvictedMB.Load()
}

// evictFileCache evicts the evictable file cache and waits until its pages are
// back at Windows (the memory file's releaser closes the 2 MiB sections it
// covers entirely; the rest stays committed).
func (l *Loader) evictFileCache() {
	mf := l.k.MemoryFile()
	before := mf.PageCacheBytes()
	if before < fileCacheEvictMin {
		return
	}
	start := time.Now()
	extents := mf.HostMemoryStats().LiveExtents
	mf.StartEvictions()
	mf.WaitForEvictions()
	released := mf.WaitForRelease(30 * time.Second)
	after := mf.HostMemoryStats()
	fileCacheEvictions.Add(1)
	fileCacheEvictedMB.Add(before >> 20)
	log.Infof("file cache evicted when quiet: %d MB held before, %d MB after; %d extents committed before, %d after (%d MB); released=%v in %v",
		before>>20, mf.PageCacheBytes()>>20, extents, after.LiveExtents, after.LiveExtents*2, released, time.Since(start).Round(time.Millisecond))
}

// heapSample returns the bytes allocated so far and the free heap the runtime
// holds and has not returned (runtime/metrics: no stop of the world).
func heapSample() (allocs, free uint64) {
	s := []metrics.Sample{{Name: "/gc/heap/allocs:bytes"}, {Name: "/memory/classes/heap/free:bytes"}}
	metrics.Read(s)
	return s[0].Value.Uint64(), s[1].Value.Uint64()
}

// idleHeapLoop samples at each tick (until tick returns false): a window with at
// most quiet bytes allocated is quiet, and after idleHeapQuiet quiet windows in a
// row the file cache is evicted (evict decides whether there is any) and then the
// free heap is released once.
func idleHeapLoop(tick func() bool, sample func() (allocs, free uint64), evict, release func(), quiet uint64) {
	last, _ := sample()
	n, done := 0, false
	for tick() {
		a, free := sample()
		if a-last > quiet {
			n, done = 0, false
		} else {
			n++
		}
		last = a
		if n >= idleHeapQuiet && !done {
			done = true
			evict()
			_, free = sample() // (eviction frees heap too)
			if free >= idleHeapMin {
				release()
				idleHeapReleases.Add(1)
				idleHeapReleasedMB.Add(free >> 20)
				last, _ = sample() // (the release's own allocations)
			}
		}
	}
}
