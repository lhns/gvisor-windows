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
	"fmt"
	"math"
	"slices"

	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// cpu.max, cpu.weight and cpuset.cpus through the platform (ADR 0038). On a
// platform with CPU groups (winstub: a Windows job object over the stub
// processes) a cgroup with a non-default setting gets a CPU group, with the
// strictest of its own limits and its ancestors'. Tasks put their address
// space into the group of their cgroup, or of the nearest ancestor that has
// one, before they return to application code (kernel.Task.applyCPUPolicy).
// A group stays for the life of the cgroup: removing a limit sets the group's
// limits to none, since a process cannot leave its group.
//
// A cgroup's group has the limits of the cgroup and its ancestors, so a group
// of a child limits the child alone: siblings below a limited ancestor that
// have no settings of their own share the ancestor's group, but the sum of
// the groups of siblings with settings is not capped by the ancestor.

// cpuLimits are the settings a CPU group enforces; the zero value is no limit.
type cpuLimits struct {
	// capCores is the cpu.max quota over its period (0: none).
	capCores float64
	// weight is the cpu.weight mapped to the platform's 1 to 9 (0: none).
	weight int
	// cpus is the cpuset (nil: all).
	cpus []int
}

func (l cpuLimits) isZero() bool { return l.capCores == 0 && l.weight == 0 && l.cpus == nil }

func (l cpuLimits) equal(o cpuLimits) bool {
	return l.capCores == o.capCores && l.weight == o.weight && slices.Equal(l.cpus, o.cpus)
}

// within returns l restricted by the limits anc of an ancestor: the smaller
// cap and weight, and the CPUs both allow (the ancestor's if there are none,
// as in Linux).
func (l cpuLimits) within(anc cpuLimits) cpuLimits {
	r := l
	if anc.capCores != 0 && (r.capCores == 0 || anc.capCores < r.capCores) {
		r.capCores = anc.capCores
	}
	if anc.weight != 0 && (r.weight == 0 || anc.weight < r.weight) {
		r.weight = anc.weight
	}
	switch {
	case anc.cpus == nil:
	case r.cpus == nil:
		r.cpus = anc.cpus
	default:
		var both []int
		for _, c := range r.cpus {
			if slices.Contains(anc.cpus, c) {
				both = append(both, c)
			}
		}
		if len(both) == 0 {
			both = anc.cpus
		}
		r.cpus = both
	}
	return r
}

// cpuJobWeight maps cpu.weight (1 to 10000, default 100) to a platform weight
// (1 to 9, default 5), or 0 for the default.
func cpuJobWeight(w int64) int {
	if w == 100 {
		return 0
	}
	return int(min(max(math.Round(float64(w)*5/100), 1), 9))
}

// cpuGroupState is a cgroup's CPU group.
type cpuGroupState struct {
	g platform.CPUGroup
	// applied are the limits last set; protected by filesystem.cpuGroupMu.
	applied cpuLimits
}

// ownCPULimits returns the limits set on c itself. appCores is the number of
// CPUs of the application; a cpuset with all of them is no limit.
func (c *cgroup) ownCPULimits(appCores int) cpuLimits {
	var l cpuLimits
	set := c.closestCtrls.Load()
	if set == nil {
		return l
	}
	if cc, ok := set[kernel.Cgroup2CPU].(*cpu); ok && cc != nil && cc.c == c {
		if q := cc.maxUSec.Load(); q != math.MaxInt64 {
			if p := cc.periodUSec.Load(); p > 0 {
				l.capCores = float64(q) / float64(p)
			}
		}
		l.weight = cpuJobWeight(cc.weight.Load())
	}
	if cs, ok := set[kernel.Cgroup2CPUSet].(*cpuset); ok && cs != nil && cs.c == c {
		cs.mu.Lock()
		if cs.cpus != nil {
			var cpus []int
			for _, i := range cs.cpus.ToSlice() {
				if int(i) < appCores {
					cpus = append(cpus, int(i))
				}
			}
			if len(cpus) > 0 && len(cpus) < appCores {
				l.cpus = cpus
			}
		}
		cs.mu.Unlock()
	}
	return l
}

// effectiveCPULimits returns the limits that apply to c: its own within its
// ancestors'.
func (c *cgroup) effectiveCPULimits(appCores int) cpuLimits {
	var eff cpuLimits
	for cur := c; cur != nil; cur = cur.parent {
		eff = eff.within(cur.ownCPULimits(appCores))
	}
	return eff
}

func (c *cgroup) appCores() int {
	if c.fs.k == nil {
		return 0
	}
	return int(c.fs.k.ApplicationCores())
}

// cpuLimitsChanged is called after a write of cpu.max, cpu.weight or
// cpuset.cpus of c's controllers: it updates the CPU groups of c and its
// descendants and tells the tasks to apply their cgroup's policy.
func (c *cgroup) cpuLimitsChanged() {
	k := c.fs.k
	if k == nil {
		return
	}
	plat, _ := platform.CPUGroupsOf(k.Platform)
	c.fs.cpuGroupMu.Lock()
	defer c.fs.cpuGroupMu.Unlock()
	c.fs.treeMu.RLock()
	defer c.fs.treeMu.RUnlock()
	c.updateCPUGroupsLocked(plat, c.appCores())
	k.BumpCPUPolicy()
}

// updateCPUGroupsLocked creates the CPU group of c if its own settings need
// one, sets the limits of the groups of c and its descendants.
//
// +checklocksread:c.fs.treeMu
func (c *cgroup) updateCPUGroupsLocked(plat platform.CPUGroups, appCores int) {
	if plat != nil {
		g := c.cpuGrp.Load()
		if g == nil && !c.ownCPULimits(appCores).isZero() {
			ng, err := plat.NewCPUGroup()
			if err != nil {
				log.Warningf("cgroup %s: cannot create a CPU group, cpu.max is throttled by accounting: %v", c.path, err)
			} else {
				g = &cpuGroupState{g: ng}
				c.cpuGrp.Store(g)
			}
		}
		if g != nil {
			if eff := c.effectiveCPULimits(appCores); !eff.equal(g.applied) {
				if err := g.g.SetLimits(eff.capCores, eff.weight, eff.cpus); err != nil {
					log.Warningf("cgroup %s: cannot set CPU limits %+v: %v", c.path, eff, err)
					c.NoteCPUGroupError(fmt.Sprintf("set %+v: %v", eff, err))
				} else {
					g.applied = eff
				}
			}
		}
	}
	for child := range c.children {
		child.updateCPUGroupsLocked(plat, appCores) // +checklocksforce: child shares c.fs locks
	}
}

// closeCPUGroup releases c's CPU group; c has been removed.
func (c *cgroup) closeCPUGroup() {
	if g := c.cpuGrp.Swap(nil); g != nil {
		g.g.Close()
	}
}

// CPUPolicy implements kernel.Cgroup2.CPUPolicy.
func (c *cgroup) CPUPolicy() kernel.Cgroup2CPUPolicy {
	var pol kernel.Cgroup2CPUPolicy
	for cur := c; cur != nil; cur = cur.parent {
		if g := cur.cpuGrp.Load(); g != nil {
			pol.Group = g.g
			break
		}
	}
	pol.CPUs = c.effectiveCPULimits(c.appCores()).cpus
	return pol
}

// NoteCPUGroupError implements kernel.Cgroup2.NoteCPUGroupError.
func (c *cgroup) NoteCPUGroupError(msg string) {
	c.cpuGrpErr.Store(&msg)
}

// NoteCPUGroupStuck implements kernel.Cgroup2.NoteCPUGroupStuck.
func (c *cgroup) NoteCPUGroupStuck() {
	c.nrJobStuck.Add(1)
}
