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

package platform

import (
	"errors"
	"time"
)

// CPUGroups is an optional interface of a Platform that can enforce CPU limits
// on the host processes that run application code (on winstub: Windows job
// objects over the stub processes). The cgroup v2 cpu and cpuset controllers
// use it for cgroups with cpu.max, cpu.weight or cpuset.cpus set; without it
// the Sentry throttles cpu.max by accounting.
type CPUGroups interface {
	// NewCPUGroup returns a new CPU group without limits.
	NewCPUGroup() (CPUGroup, error)
}

// CPUGroup is a set of address spaces that share CPU limits.
type CPUGroup interface {
	// SetLimits replaces the group's limits. capCores is a hard cap on the
	// CPU time of the group in cores (0: none); weight is the share when
	// the host is contended, 1 to 9 with 5 the default (0: none); cpus
	// restricts the group to these host CPUs (nil: all). capCores wins over
	// weight: a group has one rate mode.
	SetLimits(capCores float64, weight int, cpus []int) error

	// Close releases the Sentry's reference. The limits stay in force for
	// address spaces that joined.
	Close()
}

// CPUGroupClock is an optional interface of a CPUGroup that can tell the host
// CPU time of its processes (ADR 0065).
type CPUGroupClock interface {
	// TakeCPUTime returns the host CPU time used by the group's processes,
	// terminated ones included, since the previous call (since the group was
	// created for the first).
	TakeCPUTime() (time.Duration, error)
}

// CPUGroupAddressSpace is an optional interface of an AddressSpace of a
// Platform that implements CPUGroups.
type CPUGroupAddressSpace interface {
	// JoinedCPUGroup returns the group the address space joined, or nil.
	JoinedCPUGroup() CPUGroup

	// JoinCPUGroup puts the address space into g. It succeeds if the address
	// space is already in g. An address space cannot leave a group, so it
	// returns ErrCPUGroupJoined if the address space is in another one.
	JoinCPUGroup(g CPUGroup) error
}

// ErrCPUGroupJoined is returned by CPUGroupAddressSpace.JoinCPUGroup if the
// address space is already in another group.
var ErrCPUGroupJoined = errors.New("address space is in another CPU group")

// SentryCPUClockOf returns p's Sentry CPU clock, looking through wrappers such
// as the address space pool.
func SentryCPUClockOf(p Platform) (SentryCPUClock, bool) {
	for p != nil {
		if c, ok := p.(SentryCPUClock); ok {
			return c, true
		}
		w, ok := p.(interface{ Unwrap() Platform })
		if !ok {
			return nil, false
		}
		p = w.Unwrap()
	}
	return nil, false
}

// CPUGroupsOf returns p's CPU groups, looking through wrappers such as the
// address space pool.
func CPUGroupsOf(p Platform) (CPUGroups, bool) {
	for p != nil {
		if g, ok := p.(CPUGroups); ok {
			return g, true
		}
		w, ok := p.(interface{ Unwrap() Platform })
		if !ok {
			return nil, false
		}
		p = w.Unwrap()
	}
	return nil, false
}
