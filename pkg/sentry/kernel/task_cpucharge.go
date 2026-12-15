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

package kernel

import (
	"time"

	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// cpuCharger is the CPU clock ticker's state for charging cpu.max and for the
// usage of capped cgroups.
type cpuCharger struct {
	// runs[i] is the run time of the i-th task of the tick since the
	// previous one.
	runs []int64
	// ents[i] is the number of Sentry entries of the i-th task of the tick
	// since the previous one, and ests[i] its estimated Sentry time per
	// entry (0: not enough samples, use the average).
	ents []uint64
	ests []uint64
	// sentryCPU is the Sentry's host CPU time at the last read. sentryOK is
	// whether that read was at the previous tick or, if the ticker stopped
	// since, when it resumed; otherwise the next read only sets the
	// baseline.
	sentryCPU time.Duration
	sentryOK  bool
	// grouped are the tasks of the tick in a CPU group with a clock, and
	// groups the groups' run time and CPU time of the tick.
	grouped []groupedTask
	groups  map[platform.CPUGroupClock]*groupTick
}

type groupedTask struct {
	t  *Task
	cg Cgroup2
	g  platform.CPUGroupClock
	d  int64
	w  float64
}

type groupTick struct {
	runs  int64
	cpu   time.Duration
	err   error
	taken bool
}

// chargeCPU charges the cpu cgroups of tasks for the CPU they used since the
// previous tick; now is the tick's gohacks.Nanotime.
//
// A task of a cgroup with a cpu.max quota enforced by the throttle, on a
// platform with host CPU clocks (systrap), is charged the host CPU time of
// its address space's processes (the stub) and its share of the Sentry's host
// CPU time, split over all tasks by their entries into the Sentry since the
// previous tick weighted by their sampled Sentry time per entry (ADR 0064). Otherwise, or if a clock fails, it is
// charged the time it ran (ADR 0061). A task of a cgroup capped by a platform
// CPU group (a Windows job) is not charged, but its share of the group's and
// the Sentry's CPU time is its usage (ADR 0065). Both kinds of task are marked
// cpuCapped and their tick samples are left out of cpu.stat. Tasks of other
// cgroups cost a walk of the cgroup per tick and no clock read.
func (k *Kernel) chargeCPU(c *cpuCharger, tasks []*Task, now int64) {
	c.runs = c.runs[:0]
	c.ents = c.ents[:0]
	c.ests = c.ests[:0]
	var sampleSum, samples uint64
	capped := false
	for _, t := range tasks {
		total := t.runTotal.Load()
		if since := t.runSince.Load(); since != 0 {
			total += now - since
		}
		d := total - t.runCharged
		if d > 0 {
			t.runCharged = total
		} else {
			d = 0
		}
		c.runs = append(c.runs, d)
		ents := t.sentryEntries.Load()
		e := ents - t.entriesCharged
		t.entriesCharged = ents
		c.ents = append(c.ents, e)
		var est uint64
		if n := t.entrySamples.Load(); n > 0 {
			sampleSum += t.entrySampleSum.Load()
			samples += n
			if n >= entrySamplesTrusted {
				est = t.entryEstimate.Load()
			}
		}
		c.ests = append(c.ests, est)
		capped = capped || t.cpuCapped
	}
	// While a capped task exists the Sentry's clock is read every tick, also
	// when no capped task ran (e.g. while its cgroup is throttled), so that
	// the delta charged when one runs again covers one tick only.
	sentry := time.Duration(-1)
	if capped {
		sentry = c.readSentry(k)
	}
	// A task's share of the Sentry's time is by its entries into the
	// Sentry times its estimated Sentry time per entry
	// (task_entrysample.go). Not by run time: that includes the stub's time
	// and, on Windows, the time a job stalls the stub, so a capped busy task
	// took the Sentry's work for other containers and the engine. Not by
	// entries alone: the engine's frequent cheap calls then took the
	// Sentry's work for a container's loop of system calls.
	avg := 1.0
	if samples > 0 {
		avg = float64(sampleSum) / float64(samples)
	}
	weight := func(i int) float64 {
		if est := c.ests[i]; est != 0 {
			return float64(c.ents[i]) * float64(est)
		}
		return float64(c.ents[i]) * avg
	}
	var sumW float64
	for i := range tasks {
		sumW += weight(i)
	}
	share := func(w float64) time.Duration {
		if sentry < 0 {
			sentry = c.readSentry(k)
		}
		if sumW == 0 {
			return 0
		}
		sh := time.Duration(float64(sentry) * w / sumW)
		k.cpuSentryStats[sentryToCapped].Add(int64(sh))
		return sh
	}
	c.grouped = c.grouped[:0]
	for i, t := range tasks {
		d := c.runs[i]
		if d == 0 {
			continue
		}
		cg := t.Cgroup2()
		if cg == nil {
			t.cpuCapped = false
			continue
		}
		throttle, group := cg.CPUCharging()
		switch {
		case throttle:
			charge := time.Duration(d)
			hosted := false
			if ac, ok := t.p.(platform.AppCPUClock); ok {
				if app, err := ac.TakeAppCPUTime(); err != nil {
					cg.NoteCPUCharge(0, 0, 0, 1)
				} else {
					if !t.cpuCapped {
						// The stub's time since the previous take was
						// not spent under the quota.
						app = 0
					}
					s := share(weight(i))
					charge, hosted = app+s, true
					cg.NoteCPUCharge(app, s, time.Duration(d), 0)
				}
			}
			t.cpuCapped = hosted
			if charge > 0 {
				cg.ChargeCPU(charge)
			}
		case group != nil:
			gc, ok := group.(platform.CPUGroupClock)
			if !ok {
				t.cpuCapped = false
				continue
			}
			if c.groups == nil {
				c.groups = make(map[platform.CPUGroupClock]*groupTick)
			}
			gt := c.groups[gc]
			if gt == nil {
				gt = &groupTick{}
				c.groups[gc] = gt
			}
			gt.runs += d
			c.grouped = append(c.grouped, groupedTask{t, cg, gc, d, weight(i)})
		default:
			t.cpuCapped = false
		}
	}
	// A CPU group's time since the previous tick is split over its tasks
	// that ran by their run time.
	for _, e := range c.grouped {
		gt := c.groups[e.g]
		if !gt.taken {
			gt.cpu, gt.err = e.g.TakeCPUTime()
			gt.taken = true
		}
		if gt.err != nil {
			e.cg.NoteCPUCharge(0, 0, 0, 1)
			e.t.cpuCapped = false
			continue
		}
		e.t.cpuCapped = true
		e.cg.NoteCPUCharge(time.Duration(int64(gt.cpu)*e.d/gt.runs), share(e.w), time.Duration(e.d), 0)
	}
	clear(c.groups)
	clear(c.grouped)
	if sentry < 0 {
		c.sentryOK = false
	} else if sentry > 0 {
		k.cpuSentryStats[sentrySeen].Add(int64(sentry))
		if sumW == 0 {
			k.cpuSentryStats[sentryNoEntries].Add(int64(sentry))
		}
	}
}

// Indexes of Kernel.cpuSentryStats.
const (
	sentrySeen      = iota // the Sentry's CPU in ticks that read it
	sentryToCapped         // shares given to capped tasks
	sentryNoEntries        // in ticks without an entry into the Sentry
	sentryResumed          // between the ticker's stop and resume, not split
)

// CPUSentryStats returns how the ticker split the Sentry's CPU time (ADR
// 0064): the time it saw, the shares given to capped tasks, the time in ticks
// without an entry into the Sentry, and the time skipped across ticker stops.
func (k *Kernel) CPUSentryStats() (seen, toCapped, noEntries, resumed time.Duration) {
	return time.Duration(k.cpuSentryStats[sentrySeen].Load()), time.Duration(k.cpuSentryStats[sentryToCapped].Load()),
		time.Duration(k.cpuSentryStats[sentryNoEntries].Load()), time.Duration(k.cpuSentryStats[sentryResumed].Load())
}

// readSentry reads the Sentry's host CPU clock and returns its advance since
// the previous read, or 0 if that is unknown.
func (c *cpuCharger) readSentry(k *Kernel) time.Duration {
	sc, ok := platform.SentryCPUClockOf(k.Platform)
	if !ok {
		return 0
	}
	cpu, err := sc.SentryCPUTime()
	if err != nil {
		c.sentryOK = false
		return 0
	}
	var d time.Duration
	if c.sentryOK {
		d = max(cpu-c.sentryCPU, 0)
	}
	c.sentryCPU, c.sentryOK = cpu, true
	return d
}

// resume is called when the ticker starts again after it stopped because
// nothing ran: the Sentry's CPU in between was not the tasks'.
func (c *cpuCharger) resume(k *Kernel) {
	if c.sentryOK {
		k.cpuSentryStats[sentryResumed].Add(int64(c.readSentry(k)))
	}
}
