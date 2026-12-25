// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

package hostcommit

import "time"

// The monitor's decisions, apart from the system calls (floor_test.go).

const (
	// fastInterval is the sampling interval close to the floor, slowInterval
	// far from it.
	fastInterval = 10 * time.Millisecond
	slowInterval = 250 * time.Millisecond
	// fastMargin is how far above twice the floor the fast interval goes on.
	fastMargin = 1 << 30
	// releaseEvery is how often the free heap goes back to Windows while below
	// the floor, when there is no reserve to drop instead.
	releaseEvery = 5 * time.Second
	// logEvery is how often a line is logged while below the floor.
	logEvery = 5 * time.Second
	// minUncrossMargin is the least of uncrossMargin.
	minUncrossMargin = 256 << 20
)

// uncrossMargin is how far above the floor the headroom must be to leave the
// crossing: at least minUncrossMargin, and a quarter of the floor's heap term,
// which swings with every GC goal (with 64 MiB the floor flapped 3 to 8 times a
// round in cleanstorm 51682321242).
func uncrossMargin(heap int64) int64 { return max(minUncrossMargin, heap/4) }

// config is what the environment sets.
type config struct {
	// reserve is whether runsc keeps a reserve of heap (RUNSC_COMMIT_RESERVE_MB).
	reserve bool
	// release is whether the free heap goes back to Windows at a crossing.
	release bool
}

// state is the monitor's state between samples.
type state struct {
	below bool
	// since is when the crossing began; lowest is the lowest headroom in it.
	since  time.Time
	lowest int64
	// lastRelease is when the heap was last released (kept across crossings).
	lastRelease time.Time
	// lastLog is when the crossing was last logged.
	lastLog time.Time
	// reserveHeld is whether the reserve is allocated.
	reserveHeld bool
}

type action int

const (
	// actCross: the floor is crossed (set Below, log).
	actCross action = iota
	// actRelease: debug.FreeOSMemory.
	actRelease
	// actDropReserve: free the reserve and collect, so its spans are free
	// committed heap for runsc.
	actDropReserve
	// actUncross: the headroom is back at the floor (clear Below, log).
	actUncross
	// actBuildReserve: allocate and touch the reserve.
	actBuildReserve
	// actLogBelow: log the state of a crossing that goes on.
	actLogBelow
)

// step returns the next state and the actions to run, in order, for a sample
// of headroom (largest limit less commit charge) against floor, in bytes.
//
// At a crossing the heap is released first, while the reserve is still held (so
// the release cannot hand the reserve's spans back to Windows), then the
// reserve is dropped. While the reserve is dropped nothing is released again,
// as that would return the reserve's spans; without a reserve the heap is
// released every releaseEvery while below. Without a reserve no release, the
// one at a crossing included, comes less than releaseEvery after the last. The
// crossing ends at floor + uncrossMargin(heap), heap being the floor's heap term. The reserve is built again once the
// headroom is above twice the floor.
func step(cfg config, s state, now time.Time, headroom, floor, heap int64) (state, []action) {
	var acts []action
	if !s.below && headroom < floor {
		s.below, s.since, s.lowest, s.lastLog = true, now, headroom, now
		acts = append(acts, actCross)
		if cfg.release && (s.reserveHeld || (!cfg.reserve && now.Sub(s.lastRelease) >= releaseEvery)) {
			s.lastRelease = now
			acts = append(acts, actRelease)
		}
		if s.reserveHeld {
			s.reserveHeld = false
			acts = append(acts, actDropReserve)
		}
		return s, acts
	}
	if s.below {
		s.lowest = min(s.lowest, headroom)
		if headroom >= floor+uncrossMargin(heap) {
			s.below = false
			acts = append(acts, actUncross)
		} else {
			if cfg.release && !cfg.reserve && now.Sub(s.lastRelease) >= releaseEvery {
				s.lastRelease = now
				acts = append(acts, actRelease)
			}
			if now.Sub(s.lastLog) >= logEvery {
				s.lastLog = now
				acts = append(acts, actLogBelow)
			}
		}
	}
	if cfg.reserve && !s.reserveHeld && headroom > 2*floor {
		s.reserveHeld = true
		acts = append(acts, actBuildReserve)
	}
	return s, acts
}

// interval is the time to the next sample: fast when the headroom is near the
// floor (commit can fall by hundreds of MB in a second), slow otherwise.
func interval(headroom, floor int64) time.Duration {
	if headroom < 2*floor+fastMargin {
		return fastInterval
	}
	return slowInterval
}

// limitedHeadroom is the smaller of the system's headroom sys and, under a job
// memory limit jobLimit, the job's (limit less its commit) and, under a
// per-process limit procLimit, this process's (limit less its private commit). A
// limit of 0 is not set. Sizes are in bytes.
func limitedHeadroom(sys int64, jobLimit, jobCommit, procLimit, procCommit uint64) int64 {
	h := sys
	if jobLimit > 0 {
		h = min(h, int64(jobLimit)-int64(jobCommit))
	}
	if procLimit > 0 {
		h = min(h, int64(procLimit)-int64(procCommit))
	}
	return h
}

// pageFileLimit is how much commit a page file adds at most: its maximum size,
// or, if the volume has less free space than the growth to it needs, its
// current size and that free space. Sizes are in bytes.
func pageFileLimit(total, maximum, free uint64) uint64 {
	if maximum > total && maximum-total > free {
		return total + free
	}
	return maximum
}
