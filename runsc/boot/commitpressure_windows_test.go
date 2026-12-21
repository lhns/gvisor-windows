// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package boot

import (
	"testing"
	"time"
)

// TestCommitLowLoop: releases only under the mark, with enough free heap or
// garbage, and at most every commitLowGap; nothing with plenty of headroom.
func TestCommitLowLoop(t *testing.T) {
	t.Setenv("RUNSC_COMMIT_LOW_MB", "1024")
	const mb = 1 << 20
	// Per tick (1 s apart): headroom, bytes allocated in the tick, free heap.
	type s struct{ avail, alloc, free uint64 }
	ss := []s{
		{4096 * mb, 500 * mb, 500 * mb}, // 1: plenty of headroom
		{512 * mb, 10 * mb, 200 * mb},   // 2: low: release
		{512 * mb, 10 * mb, 200 * mb},   // 3: within the gap
		{512 * mb, 10 * mb, 200 * mb},   // 4
		{512 * mb, 10 * mb, 200 * mb},   // 5
		{512 * mb, 10 * mb, 200 * mb},   // 6
		{512 * mb, 10 * mb, 200 * mb},   // 7: gap over: release
		{512 * mb, 10 * mb, 10 * mb},    // 8
		{512 * mb, 10 * mb, 10 * mb},    // 9
		{512 * mb, 10 * mb, 10 * mb},    // 10
		{512 * mb, 10 * mb, 10 * mb},    // 11
		{512 * mb, 10 * mb, 10 * mb},    // 12: gap over, little free, 50 MB allocated: none
		{512 * mb, 300 * mb, 10 * mb},   // 13: 350 MB allocated since: release
	}
	i := 0
	var allocs uint64
	t0 := time.Unix(1000, 0)
	var released []int
	commitLowLoop(func() bool {
		if i == len(ss) {
			return false
		}
		allocs += ss[i].alloc
		i++
		return true
	}, func() (uint64, uint64) { return ss[i-1].avail, 16384 * mb },
		func() (uint64, uint64) { return allocs, ss[i-1].free },
		func() { released = append(released, i) },
		func() time.Time { return t0.Add(time.Duration(i) * time.Second) })
	want := []int{2, 7, 13}
	if len(released) != len(want) {
		t.Fatalf("released at ticks %v, want %v", released, want)
	}
	for j := range want {
		if released[j] != want[j] {
			t.Fatalf("released at ticks %v, want %v", released, want)
		}
	}
}
