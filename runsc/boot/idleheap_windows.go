// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package boot

import (
	"os"
	"runtime/metrics"
	"strconv"
	"sync/atomic"
	"time"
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

// ReleaseHeapWhenIdle starts returning the free heap after each busy period.
func (l *Loader) ReleaseHeapWhenIdle() {
	d := idleHeapWindow()
	if d <= 0 {
		return
	}
	t := time.NewTicker(d)
	go idleHeapLoop(func() bool { <-t.C; return true }, heapSample, l.freeOSMemory, uint64(d.Seconds()*idleHeapQuietRate))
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
// row the free heap is released once.
func idleHeapLoop(tick func() bool, sample func() (allocs, free uint64), release func(), quiet uint64) {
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
			if free >= idleHeapMin {
				release()
				idleHeapReleases.Add(1)
				idleHeapReleasedMB.Add(free >> 20)
				last, _ = sample() // (the release's own allocations)
			}
		}
	}
}
