// Copyright 2018 The gVisor Authors.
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

package linux

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/limits"
)

// Scheduling policy and priority handling follows kernel/sched/syscalls.c
// (Linux 6.x). The Sentry only stores and reports the policy and real-time
// priority: it does not schedule real-time, the host does the scheduling.

const (
	// maxRTPrio is MAX_RT_PRIO-1, the highest real-time priority.
	maxRTPrio = 99
)

func isRTPolicy(policy uint) bool {
	return policy == linux.SCHED_FIFO || policy == linux.SCHED_RR
}

// isSchedulerSupported returns whether policy can be set. SCHED_DEADLINE is
// not supported (it needs runtime/deadline/period).
func isSchedulerSupported(policy uint) bool {
	switch policy {
	case linux.SCHED_NORMAL, linux.SCHED_FIFO, linux.SCHED_RR, linux.SCHED_BATCH, linux.SCHED_IDLE:
		return true
	}
	return false
}

// checkAndSetSched validates and applies a new policy and real-time priority
// on task on behalf of t, like __sched_setscheduler().
func checkAndSetSched(t, task *kernel.Task, policy uint, prio int32, reset bool) error {
	if !isSchedulerSupported(policy) {
		return linuxerr.EINVAL
	}
	if prio < 0 || prio > maxRTPrio || isRTPolicy(policy) != (prio != 0) {
		return linuxerr.EINVAL
	}
	oldPolicy, oldPrio, oldReset := task.SchedPolicy()
	if !t.HasRootCapability(linux.CAP_SYS_NICE) {
		if isRTPolicy(policy) {
			rlim := task.Limits().Get(limits.RealTimePriority).Cur
			if policy != oldPolicy && rlim == 0 {
				return linuxerr.EPERM
			}
			if prio > oldPrio && uint64(prio) > rlim {
				return linuxerr.EPERM
			}
		}
		// Normal users shall not clear SCHED_RESET_ON_FORK.
		if oldReset && !reset {
			return linuxerr.EPERM
		}
	}
	task.SetSchedPolicy(policy, prio, reset)
	return nil
}

// schedTarget finds the task for pid (0 is the caller) and, when modify is
// set, checks that t may change it.
func schedTarget(t *kernel.Task, pid kernel.ThreadID, modify bool) (*kernel.Task, error) {
	if pid == 0 {
		return t, nil
	}
	task := t.PIDNamespace().TaskWithID(pid)
	if task == nil {
		return nil, linuxerr.ESRCH
	}
	// See kernel/sched/syscalls.c:user_check_sched_setscheduler().
	if modify && !canSetTaskNice(t, task) {
		return nil, linuxerr.EPERM
	}
	return task, nil
}

// SchedParam replicates struct sched_param in sched.h.
//
// +marshal
type SchedParam struct {
	schedPriority int32
}

// SchedGetparam implements linux syscall sched_getparam(2).
func SchedGetparam(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	pid := args[0].Int()
	param := args[1].Pointer()
	if param == 0 || pid < 0 {
		return 0, nil, linuxerr.EINVAL
	}
	task, err := schedTarget(t, kernel.ThreadID(pid), false)
	if err != nil {
		return 0, nil, err
	}
	_, prio, _ := task.SchedPolicy()
	r := SchedParam{schedPriority: prio}
	if _, err := r.CopyOut(t, param); err != nil {
		return 0, nil, err
	}
	return 0, nil, nil
}

// SchedSetparam implements linux syscall sched_setparam(2).
func SchedSetparam(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	pid := args[0].Int()
	param := args[1].Pointer()
	if param == 0 || pid < 0 {
		return 0, nil, linuxerr.EINVAL
	}
	var r SchedParam
	if _, err := r.CopyIn(t, param); err != nil {
		return 0, nil, err
	}
	task, err := schedTarget(t, kernel.ThreadID(pid), true)
	if err != nil {
		return 0, nil, err
	}
	policy, _, reset := task.SchedPolicy()
	return 0, nil, checkAndSetSched(t, task, policy, r.schedPriority, reset)
}

// SchedGetscheduler implements linux syscall sched_getscheduler(2).
func SchedGetscheduler(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	pid := kernel.ThreadID(args[0].Int())
	if pid < 0 {
		return 0, nil, linuxerr.EINVAL
	}
	task, err := schedTarget(t, pid, false)
	if err != nil {
		return 0, nil, err
	}
	policy, _, reset := task.SchedPolicy()
	if reset {
		policy |= linux.SCHED_RESET_ON_FORK
	}
	return uintptr(policy), nil, nil
}

// SchedSetscheduler implements linux syscall sched_setscheduler(2).
func SchedSetscheduler(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	pid := kernel.ThreadID(args[0].Int())
	uPolicy := args[1].Int()
	param := args[2].Pointer()

	if pid < 0 || uPolicy < 0 || param == 0 {
		return 0, nil, linuxerr.EINVAL
	}
	reset := uPolicy&linux.SCHED_RESET_ON_FORK != 0
	policy := uint(uPolicy &^ linux.SCHED_RESET_ON_FORK)
	var r SchedParam
	if _, err := r.CopyIn(t, param); err != nil {
		return 0, nil, err
	}
	task, err := schedTarget(t, pid, true)
	if err != nil {
		return 0, nil, err
	}
	return 0, nil, checkAndSetSched(t, task, policy, r.schedPriority, reset)
}

// SchedGetPriorityMax implements linux syscall sched_get_priority_max(2).
func SchedGetPriorityMax(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	switch policy := args[0].Int(); policy {
	case linux.SCHED_FIFO, linux.SCHED_RR:
		return maxRTPrio, nil, nil
	case linux.SCHED_NORMAL, linux.SCHED_BATCH, linux.SCHED_IDLE, linux.SCHED_DEADLINE:
		return 0, nil, nil
	}
	return 0, nil, linuxerr.EINVAL
}

// SchedGetPriorityMin implements linux syscall sched_get_priority_min(2).
func SchedGetPriorityMin(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	switch policy := args[0].Int(); policy {
	case linux.SCHED_FIFO, linux.SCHED_RR:
		return 1, nil, nil
	case linux.SCHED_NORMAL, linux.SCHED_BATCH, linux.SCHED_IDLE, linux.SCHED_DEADLINE:
		return 0, nil, nil
	}
	return 0, nil, linuxerr.EINVAL
}
