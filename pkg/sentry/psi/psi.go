// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

// Package psi is the Sentry's pressure stall information: the numbers behind
// /proc/pressure/{cpu,memory,io}. It follows Linux kernel/sched/psi.c (v6.x)
// and Documentation/accounting/psi.rst.
//
// Only memory has a source, and only "some": Stall is called where a task
// waits for memory (the memory cgroup OOM wait, and below the host commit
// floor of ADR 0074). The Sentry cannot tell when every non-idle task is
// stalled without scheduling bookkeeping on hot paths, so "full" stays at zero
// for every resource, and cpu and io have no source at all: their files read
// zeros and their triggers never fire. A container that never opens the files
// pays nothing: Stall runs only while a task is already sleeping, and the
// trigger timer runs only while a trigger exists.
//
// The state is per process (one Sentry per process) and is not saved.
package psi

import (
	"math"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Resource is a resource with a pressure file.
type Resource int

// The resources.
const (
	CPU Resource = iota
	Memory
	IO
	numResources
)

// Kind is some or full.
type Kind int

// The kinds.
const (
	Some Kind = iota
	Full
	numKinds
)

// MaxWindow is the longest trigger window (psi.c WINDOW_MAX_US).
const MaxWindow = 10 * time.Second

// avgWindows are the seconds of avg10, avg60 and avg300.
var avgWindows = [3]float64{10, 60, 300}

type group struct {
	mu sync.Mutex

	// totalNs is the time stalled, by kind.
	totalNs [numKinds]uint64

	// lastEnd is the end of the last stall interval, so that overlapping
	// stalls of several tasks count once (the "some" state is a union).
	lastEnd time.Time

	// avg is the averages in percent, by kind, as of avgAt. avgNs is the
	// total at avgAt. They are brought up to date when read.
	avg   [numKinds][3]float64
	avgAt time.Time
	avgNs [numKinds]uint64

	triggers []*Trigger
	timer    *time.Timer
	// gen changes whenever the timer is stopped, so that a tick already
	// running does not re-arm a stopped chain.
	gen uint64
}

var groups [numResources]group

// Stall records that a task waited for res from start to end.
func Stall(res Resource, start, end time.Time) {
	g := &groups[res]
	g.mu.Lock()
	if start.Before(g.lastEnd) {
		start = g.lastEnd
	}
	if end.After(start) {
		g.totalNs[Some] += uint64(end.Sub(start))
		g.lastEnd = end
	}
	g.mu.Unlock()
}

// Stats is what one line of a pressure file shows.
type Stats struct {
	// Avg10, Avg60 and Avg300 are the share of time stalled over the last 10,
	// 60 and 300 seconds, in hundredths of a percent.
	Avg10, Avg60, Avg300 uint64
	// TotalUs is the time stalled since the start, in microseconds.
	TotalUs uint64
}

// Read returns the some and full lines of res.
func Read(res Resource) (some, full Stats) {
	g := &groups[res]
	g.mu.Lock()
	defer g.mu.Unlock()
	g.updateAvgLocked(time.Now())
	conv := func(k Kind) Stats {
		a := g.avg[k]
		return Stats{uint64(a[0] * 100), uint64(a[1] * 100), uint64(a[2] * 100), g.totalNs[k] / 1000}
	}
	return conv(Some), conv(Full)
}

// updateAvgLocked folds the stall since the last update into the averages.
// Linux does this every 2 s with a per-period decay; the Sentry does it when
// read, with the continuous form of the same decay, assuming the stall was
// spread evenly over the interval.
//
// +checklocks:g.mu
func (g *group) updateAvgLocked(now time.Time) {
	if g.avgAt.IsZero() {
		g.avgAt = now
		return
	}
	elapsed := now.Sub(g.avgAt)
	if elapsed < 2*time.Second {
		return
	}
	for k := Kind(0); k < numKinds; k++ {
		pct := 100 * float64(g.totalNs[k]-g.avgNs[k]) / float64(elapsed)
		if pct > 100 {
			pct = 100
		}
		for i, w := range avgWindows {
			e := math.Exp(-elapsed.Seconds() / w)
			g.avg[k][i] = g.avg[k][i]*e + pct*(1-e)
		}
		g.avgNs[k] = g.totalNs[k]
	}
	g.avgAt = now
}

// Trigger is a pressure trigger: it fires when the stall time in a window
// exceeds a threshold, at most once per window (psi.c struct psi_trigger).
type Trigger struct {
	g          *group
	kind       Kind
	threshold  time.Duration
	window     time.Duration
	queue      *waiter.Queue // notified with EventPri
	event      atomic.Bool
	winStart   time.Time // guarded by g.mu from here
	winStartNs uint64
	prevGrowth uint64
	lastEvent  time.Time
}

// NewTrigger creates a trigger on res that notifies q with waiter.EventPri.
// The caller has checked the arguments (see ParseTrigger).
func NewTrigger(res Resource, kind Kind, threshold, window time.Duration, q *waiter.Queue) *Trigger {
	g := &groups[res]
	t := &Trigger{g: g, kind: kind, threshold: threshold, window: window, queue: q}
	g.mu.Lock()
	defer g.mu.Unlock()
	t.winStart = time.Now()
	t.winStartNs = g.totalNs[kind]
	g.triggers = append(g.triggers, t)
	if g.timer == nil {
		g.armLocked()
	}
	return t
}

// Pending returns whether the trigger fired since the last call, and clears
// it (psi_trigger_poll's cmpxchg).
func (t *Trigger) Pending() bool { return t.event.CompareAndSwap(true, false) }

// Close destroys the trigger.
func (t *Trigger) Close() {
	g := t.g
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, o := range g.triggers {
		if o == t {
			g.triggers = append(g.triggers[:i], g.triggers[i+1:]...)
			break
		}
	}
	if len(g.triggers) == 0 && g.timer != nil {
		g.timer.Stop()
		g.timer = nil
		g.gen++
	}
}

// armLocked starts the evaluation timer: a tenth of the shortest window, like
// UPDATES_PER_WINDOW. It runs only while the group has triggers.
//
// +checklocks:g.mu
func (g *group) armLocked() {
	d := MaxWindow
	for _, t := range g.triggers {
		if t.window < d {
			d = t.window
		}
	}
	gen := g.gen
	g.timer = time.AfterFunc(d/10, func() { g.tick(gen) })
}

func (g *group) tick(gen uint64) {
	now := time.Now()
	var fired []*Trigger
	g.mu.Lock()
	if g.gen != gen { // stopped meanwhile
		g.mu.Unlock()
		return
	}
	for _, t := range g.triggers {
		if t.evalLocked(now) {
			fired = append(fired, t)
		}
	}
	g.armLocked()
	g.mu.Unlock()
	for _, t := range fired {
		t.event.Store(true)
		t.queue.Notify(waiter.EventPri)
	}
}

// evalLocked is psi_update_trigger: the growth over the window, including a
// share of the previous window's, against the threshold.
//
// +checklocks:t.g.mu
func (t *Trigger) evalLocked(now time.Time) bool {
	total := t.g.totalNs[t.kind]
	growth := total - t.winStartNs
	elapsed := now.Sub(t.winStart)
	if elapsed > t.window {
		if elapsed < 2*t.window {
			t.prevGrowth = growth
		} else {
			t.prevGrowth = 0
		}
		t.winStart = now
		t.winStartNs = total
	} else {
		growth += t.prevGrowth * uint64(t.window-elapsed) / uint64(t.window)
	}
	if growth < uint64(t.threshold) {
		return false
	}
	if now.Before(t.lastEvent.Add(t.window)) {
		return false
	}
	t.lastEvent = now
	return true
}
