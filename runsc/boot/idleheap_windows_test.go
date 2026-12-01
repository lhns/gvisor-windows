// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package boot

import "testing"

// TestIdleHeapLoop: one release per idle period, and none when little heap is free.
func TestIdleHeapLoop(t *testing.T) {
	held := []uint64{100 << 20, 1 << 20, 64 << 20}
	periods, released := 0, 0
	idleHeapLoop(func() { periods++ }, func() bool { return periods < len(held) },
		func() uint64 { return held[periods-1] }, func() { released++ })
	if periods != 3 || released != 2 {
		t.Fatalf("%d idle periods, %d releases; want 3 and 2", periods, released)
	}
}
