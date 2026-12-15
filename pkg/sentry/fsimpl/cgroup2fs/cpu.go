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
	"bytes"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

// +stateify savable
type cpu struct {
	c        *cgroup
	parent   *cpu
	detached atomicbitops.Bool

	mu cpuMutex `state:"nosave"`

	// baselineCharges records the baseline CPU time snapshot for each task
	// right when it entered or migrated into this cgroup (via enter or attach).
	// When calculating usage for live tasks, subtracting this baseline ensures we
	// only attribute CPU time burned while residing inside this cgroup.
	// +checklocks:mu
	baselineCharges map[*kernel.Task]usage.CPUStats

	// usage is the cumulative CPU time used by past tasks in this cgroup. Note
	// that this doesn't include usage by live tasks currently in the cgroup.
	// +checklocks:mu
	usage usage.CPUStats

	// weight is the CPU weight representing the cpu.weight value.
	// +checkatomic
	weight atomicbitops.Int64
	// maxUSec is the CPU quota limit representing the cpu.max quota.
	// +checkatomic
	maxUSec atomicbitops.Int64
	// periodUSec is the CPU period limit representing the cpu.max period.
	// +checkatomic
	periodUSec atomicbitops.Int64

	// The state of the cpu.max throttle. It is not saved: after a restore every
	// period starts with its full quota. See cpu_throttle.go.
	thr cpuThrottle `state:"nosave"`

	// host is the CPU time of the tasks of cc's domain measured with host
	// clocks, which replaces their tick samples in usage (ADR 0064, 0065).
	host cpuHostUsage `state:"nosave"`
}

// cpuHostUsage is the CPU time of a cpu controller's own domain measured with
// host clocks (kernel.Cgroup2.NoteCPUCharge) and the tick samples it
// replaces, in nanoseconds.
type cpuHostUsage struct {
	user, sys         atomicbitops.Int64 // measured: app, the Sentry's share
	exclUser, exclSys atomicbitops.Int64 // tick samples taken out
	wall              atomicbitops.Int64 // the run time ADR 0061 charges, shown only
	clockErrs         atomicbitops.Int64
}

// adjust replaces the excluded samples in acc by the measured time.
func (h *cpuHostUsage) adjust(acc *usage.CPUStats) {
	acc.UserTime += time.Duration(h.user.Load() - h.exclUser.Load())
	acc.SysTime += time.Duration(h.sys.Load() - h.exclSys.Load())
}

// moveTo folds h into o and clears it, for a controller that is disabled.
func (h *cpuHostUsage) moveTo(o *cpuHostUsage) {
	o.user.Add(h.user.Swap(0))
	o.sys.Add(h.sys.Swap(0))
	o.exclUser.Add(h.exclUser.Swap(0))
	o.exclSys.Add(h.exclSys.Swap(0))
	o.wall.Add(h.wall.Swap(0))
	o.clockErrs.Add(h.clockErrs.Swap(0))
}

// cpuThrottle is the cpu.max enforcement state of a cpu controller.
type cpuThrottle struct {
	mu sync.Mutex

	// used is the CPU time in microseconds charged in the current period,
	// including the overshoot carried over from earlier ones.
	used int64
	// armed is true while the period timer is running, i.e. while the controller
	// has been charged and the period has not ended without use.
	armed bool

	// on is true while the controller is throttled. ch is closed, and replaced
	// by nil, when it stops; it is read without mu.
	on    bool
	since time.Time
	ch    atomic.Pointer[chan struct{}]

	// The counters of cpu.stat.
	nrPeriods     int64
	nrThrottled   int64
	throttledUSec int64
}

// canEnter implements controller.canEnter.
func (cc *cpu) canEnter(ctx context.Context, t *kernel.Task) bool { return true }

// cancelEnter implements controller.cancelEnter.
func (cc *cpu) cancelEnter(ctx context.Context, t *kernel.Task) {}

// enter implements controller.enter.
func (cc *cpu) enter(ctx context.Context, t *kernel.Task) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	cc.baselineCharges[t] = t.CPUStats()
}

func (cc *cpu) commitTaskCharges(t *kernel.Task, charge usage.CPUStats) {
	cc.mu.Lock()
	outstandingCharge := charge.DifferenceSince(cc.baselineCharges[t])
	cc.usage.Accumulate(outstandingCharge)
	delete(cc.baselineCharges, t)
	cc.mu.Unlock()
}

// exit implements controller.exit.
func (cc *cpu) exit(ctx context.Context, t *kernel.Task) {
	cc.commitTaskCharges(t, t.CPUStats())
}

// canAttach implements controller.canAttach.
func (cc *cpu) canAttach(ctx context.Context, actx *attachCtx) bool { return true }

// cancelAttach implements controller.cancelAttach.
func (cc *cpu) cancelAttach(ctx context.Context, actx *attachCtx) {}

// attach implements controller.attach.
func (cc *cpu) attach(ctx context.Context, actx *attachCtx) {
	for t := range actx.tasks {
		var oldCPU *cpu
		if oldNode := actx.oldNodes[t]; oldNode != nil {
			if oldCtrl := oldNode.closestCtrls.Load()[kernel.Cgroup2CPU]; oldCtrl != nil {
				oldCPU = oldCtrl.(*cpu)
			}
		}
		migrateTaskCPU(t, oldCPU, cc)
	}
}

// migrateTaskCPU commits the task's outstanding usage to oldCPU and rebaselines
// it in newCPU. If oldCPU == newCPU the task stays in the same domain and the
// baseline is left alone, since rebaselining would discard its usage so far.
func migrateTaskCPU(t *kernel.Task, oldCPU, newCPU *cpu) {
	if oldCPU == newCPU {
		return
	}
	charge := t.CPUStats()
	if oldCPU != nil {
		oldCPU.commitTaskCharges(t, charge)
	}
	if newCPU != nil {
		newCPU.mu.Lock()
		newCPU.baselineCharges[t] = charge
		newCPU.mu.Unlock()
	}
}

// +checklocksread:cc.c.fs.treeMu
// +checklocksread:cc.c.fs.tasksMu
func (cc *cpu) collectCPUStatsLocked(acc *usage.CPUStats) {
	cc.accumulateDomainLocked(cc.c, acc)
	cc.mu.Lock()
	acc.Accumulate(cc.usage)
	cc.mu.Unlock()
	cc.host.adjust(acc)
}

// accumulateDomainLocked adds the live usage of every task in cc's domain to acc:
// c and its descendants without their own cpu controller, attributed against cc's
// baselines. Descendants with their own controller are recursed into via it.
// +checklocksread:c.fs.treeMu
// +checklocksread:c.fs.tasksMu
func (cc *cpu) accumulateDomainLocked(c *cgroup, acc *usage.CPUStats) {
	for t := range c.tasks {
		charge := t.CPUStats()
		cc.mu.Lock()
		outstandingCharge := charge.DifferenceSince(cc.baselineCharges[t])
		cc.mu.Unlock()
		acc.Accumulate(outstandingCharge)
	}
	for child := range c.children {
		// child shares c.fs, so c.fs.treeMu already guards child.ctrls.
		if childCtrl := child.ctrls[kernel.Cgroup2CPU]; childCtrl != nil { // +checklocksforce: child shares c.fs locks
			childCtrl.(*cpu).collectCPUStatsLocked(acc) // +checklocksforce: child shares c.fs locks
		} else {
			cc.accumulateDomainLocked(child, acc) // +checklocksforce: child shares c.fs locks
		}
	}
}

func (cc *cpu) collectCPUStats() usage.CPUStats {
	cc.c.fs.treeMu.RLock()
	defer cc.c.fs.treeMu.RUnlock()
	cc.c.fs.tasksMu.RLock()
	defer cc.c.fs.tasksMu.RUnlock()

	var cs usage.CPUStats
	cc.collectCPUStatsLocked(&cs)
	// A sample can be excluded a moment before it shows in the task's clock.
	cs.UserTime = max(cs.UserTime, 0)
	cs.SysTime = max(cs.SysTime, 0)
	return cs
}

// forEachCPUDomainTaskLocked calls fn for every task in c's domain: c and its
// descendants without their own cpu controller.
// +checklocksread:c.fs.treeMu
// +checklocksread:c.fs.tasksMu
func (c *cgroup) forEachCPUDomainTaskLocked(fn func(t *kernel.Task)) {
	for t := range c.tasks {
		fn(t)
	}
	for child := range c.children {
		// child shares c.fs, so c.fs.treeMu already guards child.ctrls.
		if child.ctrls[kernel.Cgroup2CPU] == nil { // +checklocksforce: child shares c.fs locks
			child.forEachCPUDomainTaskLocked(fn) // +checklocksforce: child shares c.fs locks
		}
	}
}

// reparentCPUOnDisableLocked handles oldCPU being detached from c: it migrates
// c's domain tasks onto the parent's nearest cpu controller and folds oldCPU's
// accumulated usage into it, so no usage is lost.
// +checklocksread:c.fs.treeMu
func (c *cgroup) reparentCPUOnDisableLocked(oldCPU *cpu) {
	var newCPU *cpu
	if c.parent != nil {
		if newCtrl := c.parent.closestCtrls.Load()[kernel.Cgroup2CPU]; newCtrl != nil {
			newCPU = newCtrl.(*cpu)
		}
	}
	c.fs.tasksMu.RLock()
	c.forEachCPUDomainTaskLocked(func(t *kernel.Task) {
		migrateTaskCPU(t, oldCPU, newCPU)
	})
	c.fs.tasksMu.RUnlock()

	if newCPU == nil {
		return
	}
	oldCPU.mu.Lock()
	reparented := oldCPU.usage
	oldCPU.usage = usage.CPUStats{}
	oldCPU.mu.Unlock()
	newCPU.mu.Lock()
	newCPU.usage.Accumulate(reparented)
	newCPU.mu.Unlock()
	oldCPU.host.moveTo(&newCPU.host)
}

// interfaceFiles implements controller.interfaceFiles.
func (cc *cpu) interfaceFiles() []interfaceFile {
	return []interfaceFile{
		{name: "cpu.stat", source: &cpuStat{cc: cc}, perm: 0444, showAtRoot: true},
		{name: "cpu.max", source: &cpuMax{cc: cc}, perm: 0644},
		{name: "cpu.weight", source: &cpuWeight{cc: cc}, perm: 0644},
	}
}

// interfaceFileNames implements controller.interfaceFileNames.
func (cc *cpu) interfaceFileNames() []string {
	return []string{"cpu.stat", "cpu.max", "cpu.weight"}
}

// +stateify savable
type cpuStat struct {
	cc *cpu
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (cstat *cpuStat) Generate(ctx context.Context, buf *bytes.Buffer) error {
	cs := cstat.cc.collectCPUStats()
	usageUSec := (cs.UserTime + cs.SysTime).Microseconds()
	userUSec := cs.UserTime.Microseconds()
	sysUSec := cs.SysTime.Microseconds()
	nrPeriods, nrThrottled, throttledUSec := cstat.cc.throttleStats()
	fmt.Fprintf(buf, "usage_usec %d\nuser_usec %d\nsystem_usec %d\nnice_usec 0\nnr_periods %d\nnr_throttled %d\nthrottled_usec %d\nnr_bursts 0\nburst_usec 0\nnr_job_stuck %d\n", usageUSec, userUSec, sysUSec, nrPeriods, nrThrottled, throttledUSec, cstat.cc.c.nrJobStuck.Load())
	// What was measured with host CPU clocks in the cgroup's own domain (ADR
	// 0064, 0065), only for a cgroup that has some.
	h := &cstat.cc.host
	if app, errs := h.user.Load(), h.clockErrs.Load(); app != 0 || errs != 0 {
		fmt.Fprintf(buf, "charge_app_usec %d\ncharge_sentry_usec %d\ncharge_wall_usec %d\ncharge_clock_errors %d\n", app/1000, h.sys.Load()/1000, h.wall.Load()/1000, errs)
	}
	// Sandbox-wide, cumulative: how the ticker split the Sentry's CPU time
	// while a task was capped (diagnostic, ADR 0064).
	if k := cstat.cc.c.fs.k; k != nil {
		if seen, toCapped, noEntries, resumed := k.CPUSentryStats(); seen != 0 || resumed != 0 {
			fmt.Fprintf(buf, "charge_k_sentry_seen_usec %d\ncharge_k_sentry_to_capped_usec %d\ncharge_k_sentry_no_entries_usec %d\ncharge_k_sentry_resumed_usec %d\n", seen.Microseconds(), toCapped.Microseconds(), noEntries.Microseconds(), resumed.Microseconds())
		}
	}
	// job_error is non-numeric in a flat-keyed file: print it only when set.
	if msg := cstat.cc.c.jobError(); msg != "" {
		fmt.Fprintf(buf, "job_error %q\n", msg)
	}
	return nil
}

// +stateify savable
type cpuMax struct {
	cc *cpu
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (cm *cpuMax) Generate(ctx context.Context, buf *bytes.Buffer) error {
	quota := cm.cc.maxUSec.Load()
	period := cm.cc.periodUSec.Load()
	if quota == math.MaxInt64 {
		fmt.Fprintf(buf, "max %d\n", period)
	} else {
		fmt.Fprintf(buf, "%d %d\n", quota, period)
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
//
// The quota is enforced by the platform's CPU group, see cpu_group.go, or by
// the CPU clock ticker, see cpu_throttle.go.
func (cm *cpuMax) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if src.NumBytes() > 1024 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	str := strings.TrimSpace(string(buf))
	fields := strings.Fields(str)
	if len(fields) < 1 || len(fields) > 2 {
		return 0, linuxerr.EINVAL
	}

	var quota int64
	if fields[0] == "max" {
		quota = math.MaxInt64
	} else {
		val, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || val <= 0 {
			return 0, linuxerr.EINVAL
		}
		quota = val
	}

	var period int64
	if len(fields) == 2 {
		val, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || val <= 0 {
			return 0, linuxerr.EINVAL
		}
		period = val
	} else {
		period = cm.cc.periodUSec.Load()
	}

	cm.cc.maxUSec.Store(quota)
	cm.cc.periodUSec.Store(period)
	cm.cc.c.cpuLimitsChanged()
	cm.cc.recheckThrottle()
	return int64(len(buf)), nil
}

// +stateify savable
type cpuWeight struct {
	cc *cpu
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (cw *cpuWeight) Generate(ctx context.Context, buf *bytes.Buffer) error {
	fmt.Fprintf(buf, "%d\n", cw.cc.weight.Load())
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
//
// The weight is enforced by the platform's CPU group, if it has one.
func (cw *cpuWeight) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if src.NumBytes() > 1024 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	str := strings.TrimSpace(string(buf))
	val, err := strconv.ParseInt(str, 10, 64)
	if err != nil {
		return 0, linuxerr.EINVAL
	}
	if val < 1 || val > 10000 {
		return 0, linuxerr.ERANGE
	}
	cw.cc.weight.Store(val)
	cw.cc.c.cpuLimitsChanged()
	return int64(len(buf)), nil
}

// detach implements controller.detach.
func (cc *cpu) detach() {
	cc.detached.Store(true)
}

// isActive implements controller.isActive.
func (cc *cpu) isActive() bool {
	return !cc.detached.Load()
}

// jobError returns the last error of c's CPU group, or "".
func (c *cgroup) jobError() string {
	if p := c.cpuGrpErr.Load(); p != nil {
		return *p
	}
	return ""
}
