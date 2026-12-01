// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package boot

import "testing"

// TestIdleHeapLoop: one release after two quiet windows, none while busy, none
// again until a busy window has passed, and none when little heap is free.
func TestIdleHeapLoop(t *testing.T) {
	const mb = 1 << 20
	// Per window: bytes allocated in it and the free heap at its end.
	type w struct{ alloc, free uint64 }
	ws := []w{
		{100 * mb, 200 * mb}, // busy
		{1 * mb, 200 * mb},   // quiet 1
		{0, 200 * mb},        // quiet 2: release
		{0, 200 * mb},        // still quiet: no second release
		{50 * mb, 100 * mb},  // busy
		{0, 100 * mb},        // quiet 1
		{0, 100 * mb},        // quiet 2: release
		{80 * mb, 10 * mb},   // busy
		{0, 10 * mb},
		{0, 10 * mb}, // quiet 2 with 10 MB free: none
	}
	var i int
	var allocs uint64
	sample := func() (uint64, uint64) {
		if i == 0 {
			return allocs, 0
		}
		return allocs, ws[i-1].free
	}
	var releasedAt []int
	tick := func() bool {
		if i == len(ws) {
			return false
		}
		allocs += ws[i].alloc
		i++
		return true
	}
	idleHeapLoop(tick, sample, func() { releasedAt = append(releasedAt, i) }, 5*mb)
	if len(releasedAt) != 2 || releasedAt[0] != 3 || releasedAt[1] != 7 {
		t.Fatalf("released after windows %v, want [3 7]", releasedAt)
	}
}
