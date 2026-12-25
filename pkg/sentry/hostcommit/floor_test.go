// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

package hostcommit

import (
	"slices"
	"testing"
	"time"
)

const floor = 600 << 20

var t0 = time.Unix(1000, 0)

func run(t *testing.T, cfg config, s state, now time.Time, headroom int64, want ...action) state {
	t.Helper()
	s, got := step(cfg, s, now, headroom, floor, 0)
	if !slices.Equal(got, want) {
		t.Fatalf("step(headroom %d MB) actions = %v, want %v", headroom>>20, got, want)
	}
	return s
}

func TestCrossingReleasesThenDropsReserve(t *testing.T) {
	cfg := config{reserve: true, release: true}
	s := state{reserveHeld: true}
	run(t, cfg, s, t0, floor+1)
	s = run(t, cfg, s, t0, floor-1, actCross, actRelease, actDropReserve)
	if !s.below || s.reserveHeld {
		t.Fatalf("state after crossing = %+v", s)
	}
}

func TestNoSecondReleaseWhileReserveDropped(t *testing.T) {
	cfg := config{reserve: true, release: true}
	s := run(t, cfg, state{reserveHeld: true}, t0, 0, actCross, actRelease, actDropReserve)
	s = run(t, cfg, s, t0.Add(30*time.Second), 0, actLogBelow)
	// Back above the floor, but below twice it: the reserve stays dropped, and a
	// new crossing does not release either.
	s = run(t, cfg, s, t0.Add(31*time.Second), floor+minUncrossMargin, actUncross)
	s = run(t, cfg, s, t0.Add(32*time.Second), floor-1, actCross)
	if s.reserveHeld {
		t.Fatal("reserve rebuilt below twice the floor")
	}
}

func TestPeriodicReleaseWithoutReserve(t *testing.T) {
	cfg := config{release: true}
	s := run(t, cfg, state{}, t0, 0, actCross, actRelease)
	s = run(t, cfg, s, t0.Add(4*time.Second), 0)
	s = run(t, cfg, s, t0.Add(5*time.Second), 0, actRelease, actLogBelow)
	run(t, cfg, s, t0.Add(9*time.Second), 0)
}

func TestReleaseOff(t *testing.T) {
	cfg := config{reserve: true}
	s := run(t, cfg, state{reserveHeld: true}, t0, 0, actCross, actDropReserve)
	run(t, cfg, s, t0.Add(time.Minute), 0, actLogBelow)
}

func TestRebuildAboveTwiceFloor(t *testing.T) {
	cfg := config{reserve: true, release: true}
	s := run(t, cfg, state{reserveHeld: true}, t0, 0, actCross, actRelease, actDropReserve)
	s = run(t, cfg, s, t0.Add(time.Second), floor+minUncrossMargin, actUncross)
	s = run(t, cfg, s, t0.Add(2*time.Second), 2*floor)
	s = run(t, cfg, s, t0.Add(3*time.Second), 2*floor+1, actBuildReserve)
	if !s.reserveHeld {
		t.Fatal("reserve not held after the rebuild")
	}
	run(t, cfg, s, t0.Add(4*time.Second), 3*floor)
}

func TestOvershootTracking(t *testing.T) {
	cfg := config{}
	s := run(t, cfg, state{}, t0, floor-10, actCross)
	s = run(t, cfg, s, t0.Add(time.Second), floor-100)
	s = run(t, cfg, s, t0.Add(2*time.Second), floor-50)
	if s.lowest != floor-100 {
		t.Fatalf("lowest = %d, want %d", s.lowest, floor-100)
	}
	if !s.since.Equal(t0) {
		t.Fatalf("since = %v, want %v", s.since, t0)
	}
	s = run(t, cfg, s, t0.Add(3*time.Second), floor+minUncrossMargin, actUncross)
	if s.below {
		t.Fatal("still below after the headroom reached the floor")
	}
}

func TestHysteresis(t *testing.T) {
	cfg := config{}
	s := run(t, cfg, state{}, t0, floor-1, actCross)
	s = run(t, cfg, s, t0.Add(time.Second), floor)
	s = run(t, cfg, s, t0.Add(2*time.Second), floor+minUncrossMargin-1)
	if !s.below {
		t.Fatal("left the crossing below floor + margin")
	}
	// Back below, it is the same crossing: no second actCross.
	s = run(t, cfg, s, t0.Add(3*time.Second), floor-1)
	run(t, cfg, s, t0.Add(4*time.Second), floor+minUncrossMargin, actUncross)
}

func TestReleaseRateAcrossCrossingsWithoutReserve(t *testing.T) {
	cfg := config{release: true}
	s := run(t, cfg, state{}, t0, 0, actCross, actRelease)
	s = run(t, cfg, s, t0.Add(time.Second), floor+minUncrossMargin, actUncross)
	// Two crossings within 5 s release once.
	s = run(t, cfg, s, t0.Add(2*time.Second), 0, actCross)
	s = run(t, cfg, s, t0.Add(3*time.Second), floor+minUncrossMargin, actUncross)
	s = run(t, cfg, s, t0.Add(6*time.Second), 0, actCross, actRelease)
	if !s.lastRelease.Equal(t0.Add(6 * time.Second)) {
		t.Fatalf("lastRelease = %v", s.lastRelease)
	}
}

func TestLogWhileBelow(t *testing.T) {
	cfg := config{}
	s := run(t, cfg, state{}, t0, 0, actCross)
	s = run(t, cfg, s, t0.Add(4*time.Second), 0)
	s = run(t, cfg, s, t0.Add(5*time.Second), 0, actLogBelow)
	run(t, cfg, s, t0.Add(9*time.Second), 0)
}

func TestInterval(t *testing.T) {
	for _, c := range []struct {
		headroom int64
		want     time.Duration
	}{
		{0, fastInterval},
		{2*floor + fastMargin - 1, fastInterval},
		{2*floor + fastMargin, slowInterval},
		{100 << 30, slowInterval},
	} {
		if got := interval(c.headroom, floor); got != c.want {
			t.Errorf("interval(%d) = %v, want %v", c.headroom, got, c.want)
		}
	}
}

func TestPageFileLimit(t *testing.T) {
	const gb = 1 << 30
	for _, c := range []struct{ total, max, free, want uint64 }{
		{2 * gb, 8 * gb, 100 * gb, 8 * gb},
		{2 * gb, 8 * gb, 3 * gb, 5 * gb},
		{8 * gb, 8 * gb, 0, 8 * gb},
	} {
		if got := pageFileLimit(c.total, c.max, c.free); got != c.want {
			t.Errorf("pageFileLimit(%d, %d, %d) = %d, want %d", c.total, c.max, c.free, got, c.want)
		}
	}
}

func TestNewProcessRefusedByTestHook(t *testing.T) {
	defer TestBelowAfter.Store(0)
	base := processes.Load()
	TestBelowAfter.Store(int64(base) + 2)
	for i := 0; i < 2; i++ {
		if err := NewProcess(); err != nil {
			t.Fatalf("process %d: %v", i, err)
		}
	}
	if err := NewProcess(); err == nil {
		t.Fatal("process past TestBelowAfter was let through")
	}
	if err := Refuse(); err == nil {
		t.Fatal("Refuse let a process through below the floor")
	}
}

func TestLimitedHeadroom(t *testing.T) {
	const gb = 1 << 30
	for _, c := range []struct {
		name                                  string
		sys                                   int64
		jobLimit, jobCommit, procLimit, procC uint64
		want                                  int64
	}{
		{"no limit", 16 * gb, 0, 0, 0, 0, 16 * gb},
		{"job below the system", 16 * gb, 3 * gb, 2 * gb, 0, 0, gb},
		{"system below the job", gb, 3 * gb, gb, 0, 0, gb},
		{"job over its limit", 16 * gb, 3 * gb, 4 * gb, 0, 0, -gb},
		{"process limit", 16 * gb, 0, 0, 2 * gb, gb / 2, 3 * gb / 2},
		{"both limits", 16 * gb, 3 * gb, gb, 2 * gb, 1900 << 20, 100 << 20},
	} {
		if got := limitedHeadroom(c.sys, c.jobLimit, c.jobCommit, c.procLimit, c.procC); got != c.want {
			t.Errorf("%s: limitedHeadroom = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestUncrossMarginFollowsHeapTerm(t *testing.T) {
	if got := uncrossMargin(0); got != minUncrossMargin {
		t.Errorf("uncrossMargin(0) = %d MB, want %d", got>>20, minUncrossMargin>>20)
	}
	if got := uncrossMargin(2 << 30); got != 512<<20 {
		t.Errorf("uncrossMargin(2 GiB) = %d MB, want 512", got>>20)
	}
	cfg := config{}
	t0 := time.Unix(1000, 0)
	heap := int64(2 << 30)
	s, _ := step(cfg, state{}, t0, floor-1, floor, heap)
	if s, acts := step(cfg, s, t0.Add(time.Second), floor+minUncrossMargin, floor, heap); !s.below || slices.Contains(acts, actUncross) {
		t.Fatalf("left the floor at +256 MB with a 2 GiB heap term: %v", acts)
	}
	if s, acts := step(cfg, s, t0.Add(time.Second), floor+512<<20, floor, heap); s.below || !slices.Contains(acts, actUncross) {
		t.Fatalf("did not leave the floor at +512 MB with a 2 GiB heap term: %v", acts)
	}
}
