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

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// cpuCharger is the CPU clock ticker's state for charging cpu.max.
type cpuCharger struct {
	// runs[i] is the run time of the i-th task of the tick since the
	// previous one.
	runs []int64
	// sentryCPU is the Sentry's host CPU time at sentryAt (gohacks.Nanotime),
	// the last tick that read it; sentryAt is 0 if there was none.
	sentryCPU time.Duration
	sentryAt  int64
}

// sentryGap is how long after the previous read the Sentry's CPU clock may be
// read for a delta. Across a longer gap the ticker was stopped or no task was
// capped, and the Sentry's CPU in between was not the capped tasks'.
const sentryGap = 5 * linux.ClockTick

// chargeCPU charges the cpu cgroups of tasks for the CPU they used since the
// previous tick; now is the tick's gohacks.Nanotime.
//
// A task of a cgroup with a quota on a platform with host CPU clocks (systrap)
// is charged the host CPU time of its address space's processes (the stub)
// and its share, by run time, of the Sentry's host CPU time (ADR 0064).
// Otherwise, or if a clock fails, it is charged the time it ran (ADR 0061).
// Tasks of cgroups without a quota are not charged and no clock is read for
// them.
func (k *Kernel) chargeCPU(c *cpuCharger, tasks []*Task, now int64) {
	c.runs = c.runs[:0]
	var sum int64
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
		sum += d
	}
	sentry := time.Duration(-1) // read on first use
	for i, t := range tasks {
		d := c.runs[i]
		if d == 0 {
			continue
		}
		cg := t.Cgroup2()
		if cg == nil || !cg.CPUQuotaCharged() {
			t.cpuCapped = false
			continue
		}
		charge := time.Duration(d)
		if ac, ok := t.p.(platform.AppCPUClock); ok {
			if app, err := ac.TakeAppCPUTime(); err != nil {
				cg.NoteCPUCharge(0, 0, 0, 1)
				t.cpuCapped = false
			} else {
				if !t.cpuCapped {
					// The stub's time since the previous take was not
					// spent under the quota.
					app = 0
				}
				t.cpuCapped = true
				if sentry < 0 {
					sentry = c.sentryDelta(k, now)
				}
				share := time.Duration(int64(sentry) * d / sum)
				charge = app + share
				cg.NoteCPUCharge(app, share, time.Duration(d), 0)
			}
		}
		if charge > 0 {
			cg.ChargeCPU(charge)
		}
	}
}

// sentryDelta returns the Sentry's host CPU time since the previous tick, or 0
// if it is unknown.
func (c *cpuCharger) sentryDelta(k *Kernel, now int64) time.Duration {
	sc, ok := k.Platform.(platform.SentryCPUClock)
	if !ok {
		return 0
	}
	cpu, err := sc.SentryCPUTime()
	if err != nil {
		c.sentryAt = 0
		return 0
	}
	var d time.Duration
	if c.sentryAt != 0 && now-c.sentryAt <= sentryGap.Nanoseconds() {
		d = max(cpu-c.sentryCPU, 0)
	}
	c.sentryCPU, c.sentryAt = cpu, now
	return d
}
