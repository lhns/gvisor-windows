// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

// Package hostcommit is the host commit floor (gvisor-windows ADR 0074): below
// it, guests are refused new processes and new memory before runsc's own heap
// runs out of host commit.
//
// The monitor (Start, Windows only) sets the floor as crossed; hot paths only
// read an atomic (Below). It is a leaf package: pgalloc, mm, kernel and the
// platforms import it, never the reverse.
package hostcommit

import (
	"fmt"
	golog "log" // the engine log keeps Go's log; the Sentry's warnings are not written there
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// TestBelowAfter, when above 0 (test harnesses only: sentryguest -floor-after;
// never set from the environment or by a guest), puts the floor as crossed once
// that many new processes were let through (ADR 0074's forced test).
var TestBelowAfter atomic.Int64

var (
	// below is set by the monitor while the headroom is under the floor.
	below atomic.Bool
	// loggedRefusal is set once a refusal was logged in the current crossing;
	// the monitor clears it at each crossing.
	loggedRefusal atomic.Bool

	processes, refusedProcesses, refusedExtents atomic.Uint64
)

// Below returns whether the floor is crossed: new processes and new guest
// memory-file extents are refused.
func Below() bool {
	if below.Load() {
		return true
	}
	n := TestBelowAfter.Load()
	return n > 0 && processes.Load() >= uint64(n)
}

// NewProcess is asked before a new address space is made for a guest process
// (fork, execve). Below the floor it returns linuxerr.ENOMEM (a plain error
// would panic the errno conversion); otherwise it counts the process.
func NewProcess() error {
	if err := Refuse(); err != nil {
		return err
	}
	processes.Add(1)
	return nil
}

// Refuse is NewProcess without counting a process (vfork, whose child shares
// the parent's address space and is not counted).
func Refuse() error {
	if !Below() {
		return nil
	}
	refusedProcesses.Add(1)
	if loggedRefusal.CompareAndSwap(false, true) {
		golog.Printf("commit floor: refusing new processes (ENOMEM)")
	}
	return linuxerr.ENOMEM
}

// RefusedExtent counts a memory-file extent that was not created for a guest
// because the floor is crossed.
func RefusedExtent() { refusedExtents.Add(1) }

// Snapshot is the monitor's state for the memory dump. Sizes are in MiB.
type Snapshot struct {
	// Running is whether the monitor runs (the other sizes are 0 if not).
	Running          bool
	BelowNow         bool
	Crossings        uint64
	RefusedProcesses uint64
	RefusedExtents   uint64
	HeapReleases     uint64
	// LowestHeadroomMB is the lowest headroom seen since Start.
	LowestHeadroomMB int64
	HeadroomMB       int64
	FloorMB          int64
	LargestLimitMB   int64
	// JobCommitMB is the commit of runsc's job, read while a job memory limit is set.
	JobCommitMB uint64
}

// String is the counters line of the memory dump and sentryguest -commit-floor
// (tools/windows/ci/commithog.ps1 reads it).
func (c Snapshot) String() string {
	return fmt.Sprintf("commit floor: crossings %d, heap releases %d, refused processes %d, extents %d, lowest headroom %d MB, headroom %d MB, floor %d MB, largest limit %d MB",
		c.Crossings, c.HeapReleases, c.RefusedProcesses, c.RefusedExtents, c.LowestHeadroomMB, c.HeadroomMB, c.FloorMB, c.LargestLimitMB)
}

// Stats returns the counters and the last sample.
func Stats() Snapshot {
	s := Snapshot{
		BelowNow:         Below(),
		RefusedProcesses: refusedProcesses.Load(),
		RefusedExtents:   refusedExtents.Load(),
	}
	fillStats(&s)
	return s
}
