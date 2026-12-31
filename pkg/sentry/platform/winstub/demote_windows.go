// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build windows && amd64

// Demotion of stub threads that run guest code without coming back to the Sentry.
//
// The Go runtime turns off Windows' dynamic priority boost for its own process
// (runtime/os_windows.go: SetProcessPriorityBoost(currentProcess, 1)), so the
// runsc threads that a wait or an event wakes never get the wake boost that the
// stub processes (not Go) get, and queue behind spinning guest threads. A
// container with 8 busy shell loops (no CPU flags) made the start of a second
// container take 20-25 s (native) / 55-80 s (rewrite) instead of 0.3-0.7 s:
// runsc had ~5 threads Ready at priority 6 and ~0 running, the 8 hot stub
// threads held the CPUs. Lowering the hot stub processes one priority class made
// the start take 0.6-0.8 s in both modes; raising runsc made native worse (the
// second container's own stubs then queue behind the first).
//
// So CPU-bound guest code must not outrank the Sentry and the interactive
// threads of other guests. A guest thread whose task goroutine has slept in
// winContext.wait for longer than demoteMs runs without system calls (CPU-bound,
// or Ready behind others): its Windows thread priority is lowered by the scanner
// until it comes back (wait restores it before returning, so the Sentry never
// resumes a demoted thread). Interactive threads are never demoted, and a lone
// CPU-bound container still gets every idle CPU.
//
// WINSTUB_DEMOTE_MS (default 100; 0 turns it all off), WINSTUB_DEMOTE_PRIO
// (default -2, THREAD_PRIORITY_LOWEST). WINSTUB_PRIOBOOST=1 re-enables the Windows boost for runsc
// (experiment). Nodes: gw platform-busy-guest-engine-share, pp
// engine-win-busy-container-starves-engine; ADR 0087 (proposed).
package winstub

import (
	"sync"
	"sync/atomic"
	"time"
)

var (
	pSetThreadPriority         = k32.NewProc("SetThreadPriority")
	pSetProcessPriorityBoost   = k32.NewProc("SetProcessPriorityBoost")
	pGetCurrentProcessForBoost = k32.NewProc("GetCurrentProcess")
)

const threadPriorityNormal = 0

// demotePrio is THREAD_PRIORITY_LOWEST, two levels below the Sentry's threads.
// THREAD_PRIORITY_IDLE (-15) did not start containers faster (busystart native
// 1.42 s median against 1.21 s, rewrite 0.85 s both; gw 52978446698) and in
// native mode it broke CPU weights (oom cpu-shares-all, A/B 0.95 against
// 0.35-0.65, pp 52978450916): idle-priority guest threads are preempted by
// every wake-up, and each preemption costs a lost-%fs-base repair in the Sentry,
// which then took about 2 of 4 CPUs.
const demotePrio = -2

// Counters of all platforms, written by DumpState.
var demoteStats struct{ demotions, restores, failures atomic.Uint64 }

// demoteEntry is one sleeping wait.
type demoteEntry struct {
	h       uintptr
	dead    func() bool
	since   time.Time
	demoted bool // guarded by demoter.mu
}

// demoter is the registry of sleeping waits and its scanner.
type demoter struct {
	after time.Duration
	prio  int32

	mu      sync.Mutex
	m       map[*demoteEntry]struct{}
	running bool // a scanner goroutine exists (it exits when the registry is empty)
}

// newDemoter returns nil when ms <= 0 (the mechanism is off).
func newDemoter(ms, prio int) *demoter {
	if ms <= 0 {
		return nil
	}
	return &demoter{after: time.Duration(ms) * time.Millisecond, prio: int32(prio), m: map[*demoteEntry]struct{}{}}
}

// register notes that the thread h starts to sleep; dead reports an address space
// that is gone (its handles may be closed).
func (d *demoter) register(h uintptr, dead func() bool) *demoteEntry {
	if h == 0 {
		return nil
	}
	e := &demoteEntry{h: h, dead: dead, since: time.Now()}
	d.mu.Lock()
	d.m[e] = struct{}{}
	start := !d.running
	d.running = true
	d.mu.Unlock()
	if start {
		go d.scan()
	}
	return e
}

// unregister ends the sleep and restores the priority if it was lowered. Both
// happen under mu, so a demotion of the same entry cannot follow the restore.
func (d *demoter) unregister(e *demoteEntry) {
	if e == nil {
		return
	}
	d.mu.Lock()
	delete(d.m, e)
	if e.demoted && !e.dead() {
		d.setPrio(e.h, threadPriorityNormal, &demoteStats.restores)
	}
	d.mu.Unlock()
}

func (d *demoter) setPrio(h uintptr, prio int32, ok *atomic.Uint64) {
	if r, _, _ := pSetThreadPriority.Call(h, uintptr(prio)); r == 0 {
		demoteStats.failures.Add(1)
		return
	}
	ok.Add(1)
}

// scan demotes the entries older than after, every after/2, until the registry
// is empty.
func (d *demoter) scan() {
	tick := d.after / 2
	for {
		time.Sleep(tick)
		d.mu.Lock()
		if len(d.m) == 0 {
			d.running = false
			d.mu.Unlock()
			return
		}
		now := time.Now()
		for e := range d.m {
			if !e.demoted && now.Sub(e.since) >= d.after && !e.dead() {
				e.demoted = true
				d.setPrio(e.h, d.prio, &demoteStats.demotions)
			}
		}
		d.mu.Unlock()
	}
}

// enableBoost turns Windows' priority boost on again for this process.
func enableBoost() {
	h, _, _ := pGetCurrentProcessForBoost.Call()
	pSetProcessPriorityBoost.Call(h, 0)
}
