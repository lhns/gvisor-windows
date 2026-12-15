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

//go:build linux
// +build linux

package systrap

import (
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
)

// Host CPU clocks for cpu.max (ADR 0064). An address space runs in several
// host processes: the stub's syscall thread and its sysmsg threads, which are
// cloned without CLONE_THREAD and so are thread group leaders of their own.
// Linux lets any process read the CPU clock of a thread group leader in its
// pid namespace (clock_gettime with a process CPU clock id, no permission
// check), and the stubs are in the Sentry's.

// processCPUTime returns the CPU time of the host process pid.
func processCPUTime(pid int32) (int64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime((^pid)<<3|linux.CPUCLOCK_SCHED, &ts); err != nil {
		return 0, err
	}
	return ts.Nano(), nil
}

// takeCPUTime returns the CPU time the subprocess's host processes used since
// the previous call, or 0 on the first call after the subprocess was created
// or recycled.
func (s *subprocess) takeCPUTime() (time.Duration, error) {
	s.cpuMu.Lock()
	defer s.cpuMu.Unlock()
	fresh := s.cpuSeen == nil
	if fresh {
		s.cpuSeen = make(map[int32]int64)
	}
	var d int64
	var err error
	take := func(pid int32) {
		now, e := processCPUTime(pid)
		if e != nil {
			if err == nil {
				err = e
			}
			return
		}
		if prev, ok := s.cpuSeen[pid]; ok {
			d += now - prev
		} else if !fresh {
			// A sysmsg thread created since the previous call.
			d += now
		}
		s.cpuSeen[pid] = now
	}
	take(s.syscallThread.thread.tgid)
	s.sysmsgThreadsMu.RLock()
	for _, st := range s.sysmsgThreads {
		take(st.thread.tgid)
	}
	s.sysmsgThreadsMu.RUnlock()
	if err != nil && s.dead.Load() {
		// The stub is gone with its task; nothing to charge.
		return 0, nil
	}
	return time.Duration(max(d, 0)), err
}

// resetCPUTime makes the next takeCPUTime start over, for a recycled
// subprocess.
func (s *subprocess) resetCPUTime() {
	s.cpuMu.Lock()
	s.cpuSeen = nil
	s.cpuMu.Unlock()
}

// TakeAppCPUTime implements platform.AppCPUClock.TakeAppCPUTime.
func (c *platformContext) TakeAppCPUTime() (time.Duration, error) {
	sc := c.sharedContext.Load()
	if sc == nil {
		return 0, nil
	}
	s := sc.subprocess
	if s.dead.Load() || !s.TryIncRef() {
		return 0, nil
	}
	defer s.DecRef(s.release)
	return s.takeCPUTime()
}

// SentryCPUTime implements platform.SentryCPUClock.SentryCPUTime.
func (*Systrap) SentryCPUTime() (time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_PROCESS_CPUTIME_ID, &ts); err != nil {
		return 0, err
	}
	return time.Duration(ts.Nano()), nil
}
