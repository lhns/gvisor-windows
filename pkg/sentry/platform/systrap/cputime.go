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
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/gohacks"
	"gvisor.dev/gvisor/pkg/log"
)

// Host CPU clocks for cpu.max (ADR 0064). An address space runs in several
// host processes: the stub's syscall thread and its sysmsg threads, which are
// cloned without CLONE_THREAD and so are thread group leaders of their own.
// Linux lets any process read the CPU clock of a thread group leader in its
// pid namespace (clock_gettime with a process CPU clock id, no permission
// check), and the stubs are in the Sentry's.

// cpuClockWarned is set once a failed clock read was logged.
var cpuClockWarned atomicbitops.Bool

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
				if !s.dead.Load() && cpuClockWarned.CompareAndSwap(false, true) {
					log.Warningf("cpu.max: reading the CPU clock of stub process %d failed: %v; charging run time instead", pid, e)
				}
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
	// No reference is taken: if the task released the subprocess meanwhile
	// and it was recycled, this reads another address space's stubs once,
	// which is harmless; a reference could race the pool's InitRefs.
	s := sc.subprocess
	if s.dead.Load() {
		return 0, nil
	}
	return s.takeCPUTime()
}

// tscBase and nsBase are a cputicks() and a gohacks.Nanotime() reading taken
// together at the platform's start, to convert cputicks() to nanoseconds by
// the measured rate rather than the nominal one.
var tscBase, nsBase int64

func initTicksToNs() {
	tscBase, nsBase = cputicks(), gohacks.Nanotime()
}

// ticksToNs converts a cputicks() duration to nanoseconds.
func ticksToNs(t cpuTicks) time.Duration {
	if dt, dn := cputicks()-tscBase, gohacks.Nanotime()-nsBase; tscBase != 0 && dn >= int64(100*time.Millisecond) && dt > 0 {
		return time.Duration(float64(t) * float64(dn) / float64(dt))
	}
	return time.Duration(uint64(t) * uint64(time.Second) / cputicksFreq())
}

// LastSwitchOverhead implements platform.SwitchOverhead.LastSwitchOverhead.
func (c *platformContext) LastSwitchOverhead() time.Duration {
	sc := c.sharedContext.Load()
	if sc == nil {
		return 0
	}
	return ticksToNs(sc.switchOverhead)
}

// SentryCPUTime implements platform.SentryCPUClock.SentryCPUTime.
func (*Systrap) SentryCPUTime() (time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_PROCESS_CPUTIME_ID, &ts); err != nil {
		return 0, err
	}
	return time.Duration(ts.Nano()), nil
}
