// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package boot

import (
	"os"
	"runtime"
	"strconv"
	"sync/atomic"
	"time"
)

// The Go runtime keeps freed heap and returns it to Windows over minutes, so an
// engine that has started containers holds several hundred MB it no longer uses
// (docs/results/1v-engine-memory.md, 3h-idle-memory.md). Once the kernel has been
// idle for idleHeapDelay after running, the free heap goes back to Windows, if
// there is at least idleHeapMin of it. One release per idle period: the next
// waits for a task to run again.
const idleHeapMin = 32 << 20

// idleHeapDelay is RUNSC_IDLE_HEAP_RELEASE (seconds, 0: off), 5 s by default.
func idleHeapDelay() time.Duration {
	if v, ok := os.LookupEnv("RUNSC_IDLE_HEAP_RELEASE"); ok {
		if n, err := strconv.ParseFloat(v, 64); err == nil {
			return time.Duration(n * float64(time.Second))
		}
	}
	return 5 * time.Second
}

var idleHeapReleases, idleHeapReleasedMB atomic.Uint64

// IdleHeapReleases returns how often the free heap went back to Windows when
// the kernel was idle, and how much (MB, the free heap held before each).
func IdleHeapReleases() (n, mb uint64) {
	return idleHeapReleases.Load(), idleHeapReleasedMB.Load()
}

// ReleaseHeapWhenIdle starts returning the free heap after each busy period.
func (l *Loader) ReleaseHeapWhenIdle() {
	d := idleHeapDelay()
	if d <= 0 {
		return
	}
	go func() {
		for {
			l.k.WaitForIdle(d)
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			if free := ms.HeapIdle - ms.HeapReleased; free >= idleHeapMin {
				l.freeOSMemory()
				idleHeapReleases.Add(1)
				idleHeapReleasedMB.Add(free >> 20)
			}
			l.k.WaitForTaskActivity(nil)
		}
	}()
}
