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

package cgroup2fs

import (
	"math"
	"time"

	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// On a platform with CPU groups a cgroup with a CPU group is limited by the
// platform instead (cpu_group.go) and is not charged here. This is what
// remains for the other platforms (and for a cgroup whose group could not be
// created).
//
// cpu.max is enforced by accounting. The CPU clock ticker (Kernel.chargeCPU)
// charges what each task used since the previous tick (host CPU time on
// systrap, ADR 0064; run time elsewhere, ADR 0061) to the task's cpu cgroup and its
// ancestors through cgroup.ChargeCPU. A controller whose charge in the current
// period reaches the quota is throttled: the ticker preempts its running tasks
// and tasks about to return to application code wait on its channel
// (cgroup.CPUThrottle). A wall-clock timer ends each period, because the ticker
// stops while nothing runs. Time charged beyond the quota (a tick accounts up
// to a tick per core) is carried into the next period, so the average over
// several periods is the quota.

// maxThrottleDebt bounds the carried-over charge, in microseconds.
const maxThrottleDebt = 1_000_000

// charge adds d to the controller's charge and returns whether it is
// throttled. It takes no locks other than its own and does not block.
func (cc *cpu) charge(d time.Duration) bool {
	quota := cc.maxUSec.Load()
	if quota == math.MaxInt64 || cc.c.cpuGrp.Load() != nil {
		return false
	}
	t := &cc.thr
	t.mu.Lock()
	defer t.mu.Unlock()
	t.used += d.Microseconds()
	if !t.armed {
		t.armed = true
		time.AfterFunc(time.Duration(cc.periodUSec.Load())*time.Microsecond, cc.endPeriod)
	}
	if !t.on && t.used >= quota {
		cc.startThrottleLocked()
	}
	return t.on
}

// +checklocks:cc.thr.mu
func (cc *cpu) startThrottleLocked() {
	t := &cc.thr
	ch := make(chan struct{})
	t.ch.Store(&ch)
	t.on = true
	t.since = time.Now()
	t.nrThrottled++
	cc.c.fs.k.AddCPUThrottled(1)
}

// +checklocks:cc.thr.mu
func (cc *cpu) stopThrottleLocked() {
	t := &cc.thr
	if ch := t.ch.Swap(nil); ch != nil {
		close(*ch)
	}
	t.on = false
	t.throttledUSec += time.Since(t.since).Microseconds()
	cc.c.fs.k.AddCPUThrottled(-1)
}

// endPeriod is the timer function that ends a period: it refills the quota
// (keeping the overshoot), unthrottles the controller if it has quota left
// again and starts the next period unless the controller was idle.
func (cc *cpu) endPeriod() {
	t := &cc.thr
	t.mu.Lock()
	defer t.mu.Unlock()
	quota := cc.maxUSec.Load()
	t.nrPeriods++
	if quota == math.MaxInt64 {
		t.used = 0
	} else {
		t.used = min(max(t.used-quota, 0), maxThrottleDebt)
	}
	if t.on && t.used < quota {
		cc.stopThrottleLocked()
	}
	if t.used > 0 || t.on {
		time.AfterFunc(time.Duration(cc.periodUSec.Load())*time.Microsecond, cc.endPeriod)
	} else {
		t.armed = false
	}
}

// recheckThrottle lets a throttled controller go on after cpu.max was changed
// to a quota it has not used up.
func (cc *cpu) recheckThrottle() {
	t := &cc.thr
	t.mu.Lock()
	defer t.mu.Unlock()
	if quota := cc.maxUSec.Load(); t.on && (quota == math.MaxInt64 || t.used < quota || cc.c.cpuGrp.Load() != nil) {
		cc.stopThrottleLocked()
	}
}

func (cc *cpu) throttleStats() (nrPeriods, nrThrottled, throttledUSec int64) {
	t := &cc.thr
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.nrPeriods, t.nrThrottled, t.throttledUSec
}

// cpuOf returns the cpu controller that covers c.
func cpuOf(c *cgroup) *cpu {
	if set := c.closestCtrls.Load(); set != nil {
		if cc, ok := set[kernel.Cgroup2CPU].(*cpu); ok {
			return cc
		}
	}
	return nil
}

// ChargeCPU implements kernel.Cgroup2.ChargeCPU.
func (c *cgroup) ChargeCPU(d time.Duration) bool {
	throttled := false
	for cc := cpuOf(c); cc != nil; cc = cc.parent {
		if cc.charge(d) {
			throttled = true
		}
	}
	return throttled
}

// CPUCharging implements kernel.Cgroup2.CPUCharging.
func (c *cgroup) CPUCharging() (throttle bool, group platform.CPUGroup) {
	for cc := cpuOf(c); cc != nil && !throttle; cc = cc.parent {
		throttle = cc.maxUSec.Load() != math.MaxInt64 && cc.c.cpuGrp.Load() == nil
	}
	for cur := c; cur != nil; cur = cur.parent {
		if g := cur.cpuGrp.Load(); g != nil {
			return throttle, g.g
		}
	}
	return throttle, nil
}

// NoteCPUCharge implements kernel.Cgroup2.NoteCPUCharge. It counts in c's
// domain, the closest controller, where the task's tick samples are.
func (c *cgroup) NoteCPUCharge(app, sentry, wall time.Duration, errs int64) {
	if cc := cpuOf(c); cc != nil {
		cc.host.user.Add(int64(app))
		cc.host.sys.Add(int64(sentry))
		cc.host.wall.Add(int64(wall))
		cc.host.clockErrs.Add(errs)
	}
}

// ExcludeCPUSample implements kernel.Cgroup2.ExcludeCPUSample.
func (c *cgroup) ExcludeCPUSample(user, sys time.Duration) {
	if cc := cpuOf(c); cc != nil {
		cc.host.exclUser.Add(int64(user))
		cc.host.exclSys.Add(int64(sys))
	}
}

// CPUThrottle implements kernel.Cgroup2.CPUThrottle.
func (c *cgroup) CPUThrottle() <-chan struct{} {
	for cc := cpuOf(c); cc != nil; cc = cc.parent {
		if ch := cc.thr.ch.Load(); ch != nil {
			return *ch
		}
	}
	return nil
}
