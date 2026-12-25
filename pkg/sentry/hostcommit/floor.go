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
	// releaseEvery is the least time between two releases of the free heap to
	// Windows (at a crossing, and while below the floor).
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
}

type action int

const (
	// actCross: the floor is crossed (set Below, log).
	actCross action = iota
	// actRelease: debug.FreeOSMemory.
	actRelease
	// actUncross: the headroom is back at the floor (clear Below, log).
	actUncross
	// actLogBelow: log the state of a crossing that goes on.
	actLogBelow
)

// step returns the next state and the actions to run, in order, for a sample
// of headroom (largest limit less commit charge) against floor, in bytes.
//
// At a crossing the free heap is released, and again every releaseEvery while
// below; no release, the one at a crossing included, comes less than
// releaseEvery after the last (across crossings). The crossing ends at
// floor + uncrossMargin(heap), heap being the floor's heap term.
func step(cfg config, s state, now time.Time, headroom, floor, heap int64) (state, []action) {
	var acts []action
	if !s.below && headroom < floor {
		s.below, s.since, s.lowest, s.lastLog = true, now, headroom, now
		acts = append(acts, actCross)
		if cfg.release && now.Sub(s.lastRelease) >= releaseEvery {
			s.lastRelease = now
			acts = append(acts, actRelease)
		}
		return s, acts
	}
	if s.below {
		s.lowest = min(s.lowest, headroom)
		if headroom >= floor+uncrossMargin(heap) {
			s.below = false
			acts = append(acts, actUncross)
		} else {
			if cfg.release && now.Sub(s.lastRelease) >= releaseEvery {
				s.lastRelease = now
				acts = append(acts, actRelease)
			}
			if now.Sub(s.lastLog) >= logEvery {
				s.lastLog = now
				acts = append(acts, actLogBelow)
			}
		}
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
