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
	"errors"

	"gvisor.dev/gvisor/pkg/sentry/kernel/sched"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// Cgroup CPU policy (ADR 0038). A cgroup's cpu.max, cpu.weight and
// cpuset.cpus are enforced outside the Sentry where the platform can do it: it
// offers a CPU group (a Windows job object over the stub processes) that an
// address space joins, and a process never leaves one. So a task applies the
// policy of its cgroup just before it returns to application code, and only
// when something changed (Kernel.cpuPolicyGen), it changed cgroup or it runs
// in another address space (exec).

// applyCPUPolicy applies the CPU policy of t's cgroup: the cpuset becomes the
// task's CPU mask, and the task's address space joins the cgroup's CPU group
// unless another task of another group shares the address space (a vfork child
// before its exec): then it is tried again at the next return to application
// code.
func (t *Task) applyCPUPolicy() {
	gen := t.k.cpuPolicyGen.Load()
	m := t.MemoryManager()
	if m == nil {
		return
	}
	as := m.AddressSpace()
	if !t.cpuPolicyDirty.Load() && t.cpuPolicySeen.Load() == gen && t.cpuPolicyAS == as {
		return
	}
	// Clear the flag before reading the cgroup: a move to another cgroup
	// after this sets it again.
	t.cpuPolicyDirty.Store(false)
	cg := t.Cgroup2()
	if cg == nil {
		t.cpuPolicySeen.Store(gen)
		t.cpuPolicyAS = as
		return
	}
	pol := cg.CPUPolicy()
	t.applyCPUSetPolicy(pol.CPUs)
	done := true
	if pol.Group != nil {
		if jas, ok := as.(platform.CPUGroupAddressSpace); ok {
			done = t.joinCPUGroup(cg, jas, m, pol.Group)
		}
	}
	if done {
		t.cpuPolicySeen.Store(gen)
		t.cpuPolicyAS = as
	} else {
		t.cpuPolicyDirty.Store(true)
	}
}

// applyCPUSetPolicy narrows the task's CPU mask to cpus (nil: no change).
func (t *Task) applyCPUSetPolicy(cpus []int) {
	if cpus == nil {
		return
	}
	n := uint(t.k.applicationCores)
	mask := sched.NewCPUSet(n)
	for _, c := range cpus {
		if c >= 0 && uint(c) < n {
			mask.Set(uint(c))
		}
	}
	t.SetCPUMask(mask) // fails only if the set is empty: the old mask stays
}

// joinCPUGroup puts mm's address space into g. It returns false if the task
// should try again later.
func (t *Task) joinCPUGroup(cg Cgroup2, as platform.CPUGroupAddressSpace, m *mm.MemoryManager, g platform.CPUGroup) bool {
	cur := as.JoinedCPUGroup()
	if cur == g {
		return true
	}
	if cur == nil && t.cpuGroupSharedElsewhere(m, g) {
		return false
	}
	err := as.JoinCPUGroup(g)
	switch {
	case err == nil:
	case errors.Is(err, platform.ErrCPUGroupJoined):
		cg.NoteCPUGroupStuck()
		t.warnCPUGroup("the process is in the CPU group of another cgroup and stays there: %v", err)
	default:
		cg.NoteCPUGroupError("join: " + err.Error())
		t.warnCPUGroup("cannot put the process into its cgroup's CPU group: %v", err)
	}
	return true
}

func (t *Task) warnCPUGroup(format string, args ...any) {
	if t.cpuPolicyWarned {
		return
	}
	t.cpuPolicyWarned = true
	t.Warningf("cpu: "+format, args...)
}

// cpuGroupSharedElsewhere returns whether a task outside g shares t's memory
// manager (and so its address space).
func (t *Task) cpuGroupSharedElsewhere(m *mm.MemoryManager, g platform.CPUGroup) bool {
	for _, o := range t.k.tasks.Root.TasksAppend(nil) {
		if o == t {
			continue
		}
		o.mu.Lock()
		same := o.image.MemoryManager == m
		o.mu.Unlock()
		if !same {
			continue
		}
		ocg := o.Cgroup2()
		if ocg == nil || ocg.CPUPolicy().Group != g {
			return true
		}
	}
	return false
}
