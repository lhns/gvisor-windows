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

package winstub

import (
	"fmt"
	"math"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// CPU groups as Windows job objects (ADR 0038). The guest's user-space code runs
// in the stub processes, so a job with a CPU rate cap over the stubs of a cgroup
// caps its compute. A process never leaves a job (assigning one to an unrelated
// job fails with access denied), so an address space joins at most one group and
// a stub that joined is terminated, not recycled, when released
// (recycle_windows.go). A job is nested under the job its stubs may already be
// in (the Sentry's sandbox job) as long as it has no UI limits.
//
// The Sentry's own system-call work for the guest runs on runsc.exe threads
// outside the job: it is not capped.

const (
	jobCPURateEnable    = 0x1
	jobCPURateWeight    = 0x2
	jobCPURateHardCap   = 0x4
	jobLimitAffinity    = 0x10
	jobCPURateMaxRate   = 10000
	jobCPURateMinWeight = 1
	jobCPURateMaxWeight = 9
)

// jobCPURateControl is JOBOBJECT_CPU_RATE_CONTROL_INFORMATION: the flags and
// the rate (hard cap, in 1/100 % of all CPUs) or the weight.
type jobCPURateControl struct {
	flags uint32
	value uint32
}

// cpuJob implements platform.CPUGroup.
type cpuJob struct {
	h        windows.Handle
	hostCPUs int

	mu       sync.Mutex
	closed   bool
	rateSet  bool // rate control was enabled once
	affinity bool // an affinity was set
}

var _ platform.CPUGroups = (*Platform)(nil)
var _ platform.CPUGroupAddressSpace = (*addressSpace)(nil)

// NewCPUGroup implements platform.CPUGroups.
func (p *Platform) NewCPUGroup() (platform.CPUGroup, error) {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("CreateJobObject: %w", err)
	}
	n := int(windows.GetActiveProcessorCount(windows.ALL_PROCESSOR_GROUPS))
	return &cpuJob{h: h, hostCPUs: max(n, 1)}, nil
}

// jobRate returns the hard cap CpuRate of capCores cores of hostCPUs.
func jobRate(capCores float64, hostCPUs int) uint32 {
	r := math.Round(capCores / float64(hostCPUs) * jobCPURateMaxRate)
	return uint32(min(max(r, 1), jobCPURateMaxRate))
}

// SetLimits implements platform.CPUGroup.
func (j *cpuJob) SetLimits(capCores float64, weight int, cpus []int) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return fmt.Errorf("CPU group closed")
	}
	var rc jobCPURateControl
	switch {
	case capCores > 0:
		rc = jobCPURateControl{jobCPURateEnable | jobCPURateHardCap, jobRate(capCores, j.hostCPUs)}
	case weight > 0:
		rc = jobCPURateControl{jobCPURateEnable | jobCPURateWeight, uint32(min(max(weight, jobCPURateMinWeight), jobCPURateMaxWeight))}
	case j.rateSet:
		// There is no way to turn rate control off again; all CPUs is no cap.
		rc = jobCPURateControl{jobCPURateEnable | jobCPURateHardCap, jobCPURateMaxRate}
	}
	if rc.flags != 0 {
		if _, err := windows.SetInformationJobObject(j.h, windows.JobObjectCpuRateControlInformation, uintptr(unsafe.Pointer(&rc)), uint32(unsafe.Sizeof(rc))); err != nil {
			return fmt.Errorf("SetInformationJobObject(cpu rate %+v): %w", rc, err)
		}
		j.rateSet = true
	}

	var mask uintptr
	for _, c := range cpus {
		if c >= 0 && c < 64 {
			mask |= 1 << uint(c)
		}
	}
	if len(cpus) != 0 && mask == 0 {
		return fmt.Errorf("cpus %v are not in processor group 0", cpus)
	}
	if mask != 0 || j.affinity {
		var bl windows.JOBOBJECT_BASIC_LIMIT_INFORMATION
		if mask != 0 {
			bl.LimitFlags = jobLimitAffinity
			bl.Affinity = mask
		}
		if _, err := windows.SetInformationJobObject(j.h, windows.JobObjectBasicLimitInformation, uintptr(unsafe.Pointer(&bl)), uint32(unsafe.Sizeof(bl))); err != nil {
			return fmt.Errorf("SetInformationJobObject(affinity %#x): %w", mask, err)
		}
		j.affinity = mask != 0
	}
	return nil
}

// Close implements platform.CPUGroup. The processes in the job stay in it.
func (j *cpuJob) Close() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.closed {
		j.closed = true
		windows.CloseHandle(j.h)
	}
}

// JoinedCPUGroup implements platform.CPUGroupAddressSpace.
func (as *addressSpace) JoinedCPUGroup() platform.CPUGroup {
	if j := as.cpuJob.Load(); j != nil {
		return j
	}
	return nil
}

// JoinCPUGroup implements platform.CPUGroupAddressSpace.
func (as *addressSpace) JoinCPUGroup(g platform.CPUGroup) error {
	j, ok := g.(*cpuJob)
	if !ok {
		return fmt.Errorf("not a winstub CPU group: %T", g)
	}
	if !as.cpuJob.CompareAndSwap(nil, j) {
		if as.cpuJob.Load() == j {
			return nil
		}
		return platform.ErrCPUGroupJoined
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		as.cpuJob.Store(nil)
		return fmt.Errorf("CPU group closed")
	}
	if as.dead.Load() {
		as.cpuJob.Store(nil)
		return errDead
	}
	if err := windows.AssignProcessToJobObject(j.h, windows.Handle(as.h)); err != nil {
		as.cpuJob.Store(nil)
		return fmt.Errorf("AssignProcessToJobObject: %w", err)
	}
	return nil
}
