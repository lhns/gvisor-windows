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

// cpuCharger is the CPU clock ticker's state for charging cpu.max.
type cpuCharger struct {
	// runs[i] is the run time of the i-th task of the tick since the
	// previous one.
	runs []int64
	// sentryCPU is the Sentry's host CPU time at the last read. sentryOK is
	// whether that read was at the previous tick or, if the ticker stopped
	// since, when it resumed; otherwise the next read only sets the
	// baseline.
	sentryCPU time.Duration
	sentryOK  bool
}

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
		sum += d
		capped = capped || t.cpuCapped
	}
	// While a capped task exists the Sentry's clock is read every tick, also
	// when no capped task ran (e.g. while its cgroup is throttled), so that
	// the delta charged when one runs again covers one tick only.
	sentry := time.Duration(-1)
	if capped {
		sentry = c.readSentry(k)
	}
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
					sentry = c.readSentry(k)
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
	if sentry < 0 {
		c.sentryOK = false
	}
}

// readSentry reads the Sentry's host CPU clock and returns its advance since
// the previous read, or 0 if that is unknown.
func (c *cpuCharger) readSentry(k *Kernel) time.Duration {
	sc, ok := k.Platform.(platform.SentryCPUClock)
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
		c.readSentry(k)
	}
}
