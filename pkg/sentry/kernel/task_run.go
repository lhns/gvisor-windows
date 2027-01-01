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

package kernel

import (
	"fmt"
	golog "log"
	"runtime"
	"runtime/trace"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/goid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
	"gvisor.dev/gvisor/pkg/sentry/psi"
)

// A taskRunState is a reified state in the task state machine. See README.md
// for details. The canonical list of all run states, as well as transitions
// between them, is given in run_states.dot.
//
// The set of possible states is enumerable and completely defined by the
// kernel package, so taskRunState would ideally be represented by a
// discriminated union. However, Go does not support sum types.
//
// Hence, as with TaskStop, data-free taskRunStates should be represented as
// typecast nils to avoid unnecessary allocation.
type taskRunState interface {
	// execute executes the code associated with this state over the given task
	// and returns the following state. If execute returns nil, the task
	// goroutine should exit.
	//
	// It is valid to tail-call a following state's execute to avoid the
	// overhead of converting the following state to an interface object and
	// checking for stops, provided that the tail-call cannot recurse.
	execute(*Task) taskRunState
}

// run runs the task goroutine.
//
// threadID a dummy value set to the task's TID in the root PID namespace to
// make it visible in stack dumps. A goroutine for a given task can be identified
// searching for Task.run()'s argument value.
func (t *Task) run(threadID uintptr) {
	t.goid.Store(goid.Get())

	refs.CleanupSync.Add(1)
	defer refs.CleanupSync.Done()

	// Construct t.blockingTimer here. We do this here because we can't
	// reconstruct t.blockingTimer during restore in Task.afterLoad(), because
	// kernel.timekeeper.SetClocks() hasn't been called yet.
	t.blockingTimerListener, t.blockingTimerChan = ktime.NewChannelNotifier()
	t.blockingTimer = ktime.NewSampledTimer(t.k.MonotonicClock(), t.blockingTimerListener)
	defer t.blockingTimer.Destroy()

	// If this is a newly-started task, it should check for participation in
	// group stops. If this is a task resuming after restore, it was
	// interrupted by saving. In either case, the task is initially
	// interrupted.
	t.interruptSelf()

	for {
		// Explanation for this ordering:
		//
		//	- A freshly-started task that is stopped should not do anything
		//		before it enters the stop.
		//
		//	- If taskRunState.execute returns nil, the task goroutine should
		//		exit without checking for a stop.
		//
		//	- Task.Start won't start Task.run if t.runState is nil, so this
		//		ordering is safe.
		t.doStop()
		t.runState = t.runState.execute(t)
		if t.runState == nil {
			t.accountTaskGoroutineEnter(TaskGoroutineNonexistent)
			t.goroutineStopped.Done()
			t.tg.liveGoroutines.Done()
			t.p.Release()

			ts := t.tg.pidns.owner
			ts.mu.Lock()
			ts.liveTasks--
			if ts.liveTasks == 0 {
				ts.zeroLiveTasksCond.Broadcast()
			}
			ts.mu.Unlock()
			ts.runningGoroutines.Done()

			// Deferring this store triggers a false positive in the race
			// detector (https://github.com/golang/go/issues/42599).
			t.goid.Store(0)
			// Keep argument alive because stack trace for dead variables may not be correct.
			runtime.KeepAlive(threadID)
			return
		}
	}
}

// doStop is called by Task.run to block until the task is not stopped.
func (t *Task) doStop() {
	if t.stopCount.Load() == 0 {
		return
	}
	t.p.PrepareStop()
	t.accountTaskGoroutineEnter(TaskGoroutineStopped)
	defer t.accountTaskGoroutineLeave(TaskGoroutineStopped)
	t.tg.signalHandlers.mu.Lock()
	defer t.tg.signalHandlers.mu.Unlock()
	t.tg.pidns.owner.runningGoroutines.Add(-1)
	defer t.tg.pidns.owner.runningGoroutines.Add(1)
	t.goroutineStopped.Add(-1)
	defer t.goroutineStopped.Add(1)
	for t.stopCount.RacyLoad() > 0 {
		t.endStopCond.Wait()
	}
}

// armSeccompRestartSyscallBypass arms a one-shot seccomp bypass for the
// restart_syscall that resuming t will execute, if t is quiesced for a
// checkpoint with ERESTART_RESTARTBLOCK pending. A checkpoint has no Linux
// analogue and the guest did not issue that syscall, so a filter that omits
// restart_syscall must not kill the thread. The bypass is saved with t, so it
// survives further checkpoints until t consumes or abandons it.
//
// Preconditions:
//   - The kernel is paused.
//   - The signal mutex must be locked.
//   - t is not in an internal stop (t.stop == nil), which Linux would filter.
func (t *Task) armSeccompRestartSyscallBypass() {
	if !t.haveSyscallReturn || t.seccomp.Load() == nil {
		return
	}
	if sre, ok := linuxerr.SyscallRestartErrorFromReturn(t.Arch().Return()); ok && sre == linuxerr.ERESTART_RESTARTBLOCK {
		t.bypassSeccompRestartSyscall = true
	}
}

// consumeSeccompRestartSyscallBypass returns true if the syscall about to be
// filtered is the restart_syscall that resumes a syscall interrupted by a
// checkpoint, which the guest did not issue. Any other syscall clears the
// bypass, so later restart_syscalls are filtered as on Linux.
func (t *Task) consumeSeccompRestartSyscallBypass(sysno uintptr) bool {
	bypass := t.bypassSeccompRestartSyscall
	t.bypassSeccompRestartSyscall = false
	return bypass && sysno == arch.RestartSyscallNr
}

// The runApp state checks for interrupts before executing untrusted
// application code.
//
// +stateify savable
type runApp struct{}

func (app *runApp) execute(t *Task) taskRunState {
	if t.interrupted() {
		// Checkpointing instructs tasks to stop by sending an interrupt, so we
		// must check for stops before entering runInterrupt (instead of
		// tail-calling it).
		return (*runInterrupt)(nil)
	}

	// Wait while the task's cpu cgroup is throttled by cpu.max. The wait is
	// interruptible, so signals (and a kill) are still handled.
	if t.k.cpuThrottled.Load() != 0 {
		if cg := t.Cgroup2(); cg != nil {
			if ch := cg.CPUThrottle(); ch != nil {
				t.Block(ch)
				return (*runApp)(nil)
			}
		}
	}

	// Apply the CPU policy of the task's cgroup (CPU group, CPU mask).
	if t.k.cpuPolicyGen.Load() != 0 {
		t.applyCPUPolicy()
	}

	// Execute any task work callbacks before returning to user space.
	if t.taskWorkCount.Load() > 0 {
		t.taskWorkMu.Lock()
		queue := t.taskWork
		t.taskWork = nil
		t.taskWorkCount.Store(0)
		t.taskWorkMu.Unlock()

		// Do not hold taskWorkMu while executing task work, which may register
		// more work.
		for _, work := range queue {
			work.TaskWork(t)
		}
	}

	// We're about to switch to the application again. If there's still an
	// unhandled SyscallRestartErrno that wasn't translated to an EINTR,
	// restart the syscall that was interrupted. If there's a saved signal
	// mask, restore it. (Note that restoring the saved signal mask may unblock
	// a pending signal, causing another interruption, but that signal should
	// not interact with the interrupted syscall.)
	if t.haveSyscallReturn {
		if err := t.p.PullFullState(t.MemoryManager().AddressSpace(), t.Arch()); err != nil {
			t.Warningf("Unable to pull a full state: %v", err)
			t.PrepareExit(linux.WaitStatusExit(int32(ExtractErrno(err, -1))))
			return (*runExit)(nil)
		}

		if sre, ok := linuxerr.SyscallRestartErrorFromReturn(t.Arch().Return()); ok && sre == linuxerr.ERESTART_RESTARTBLOCK {
			t.Debugf("Restarting syscall %d with restart block: not interrupted by handled signal", t.Arch().SyscallNo())
			t.Arch().RestartSyscallWithRestartBlock()
		} else {
			t.bypassSeccompRestartSyscall = false
			if ok {
				t.Debugf("Restarting syscall %d: not interrupted by handled signal", t.Arch().SyscallNo())
				t.Arch().RestartSyscall()
			}
		}
		t.haveSyscallReturn = false
	}
	if t.haveSavedSignalMask {
		t.SetSignalMask(t.savedSignalMask)
		t.haveSavedSignalMask = false
		if t.interrupted() {
			return (*runInterrupt)(nil)
		}
	}

	// Apply restartable sequences.
	if t.rseqPreempted {
		t.rseqPreempted = false
		if t.rseqAddr != 0 || t.oldRSeqCPUAddr != 0 {
			t.rseqCPU = t.CPU()
			if err := t.rseqCopyOutCPU(); err != nil {
				t.Debugf("Failed to copy CPU to %#x for rseq: %v", t.rseqAddr, err)
				t.forceSignal(linux.SIGSEGV, false)
				t.SendSignal(SignalInfoPriv(linux.SIGSEGV))
				// Re-enter the task run loop for signal delivery.
				return (*runApp)(nil)
			}
			if err := t.oldRSeqCopyOutCPU(); err != nil {
				t.Debugf("Failed to copy CPU to %#x for old rseq: %v", t.oldRSeqCPUAddr, err)
				t.forceSignal(linux.SIGSEGV, false)
				t.SendSignal(SignalInfoPriv(linux.SIGSEGV))
				// Re-enter the task run loop for signal delivery.
				return (*runApp)(nil)
			}
		}
		t.rseqInterrupt()
	}

	// Check if we need to enable single-stepping. Tracers expect that the
	// kernel preserves the value of the single-step flag set by PTRACE_SETREGS
	// whether or not PTRACE_SINGLESTEP/PTRACE_SYSEMU_SINGLESTEP is used (this
	// includes our ptrace platform, by the way), so we should only clear the
	// single-step flag if we're responsible for setting it. (clearSinglestep
	// is therefore analogous to Linux's TIF_FORCED_TF.)
	//
	// Strictly speaking, we should also not clear the single-step flag if we
	// single-step through an instruction that sets the single-step flag
	// (arch/x86/kernel/step.c:is_setting_trap_flag()). But nobody sets their
	// own TF. (Famous last words, I know.)
	clearSinglestep := false
	if t.hasTracer() {
		t.tg.pidns.owner.mu.RLock()
		if t.ptraceSinglestep {
			clearSinglestep = !t.Arch().SingleStep()
			t.Arch().SetSingleStep()
		}
		t.tg.pidns.owner.mu.RUnlock()
	}

	region := trace.StartRegion(t.traceContext, runRegion)
	if t.entrySampling {
		t.endEntrySample()
	}
	t.accountTaskGoroutineEnter(TaskGoroutineRunningApp)
	var profT0 int64
	if ProfStats {
		profT0 = profNow()
	}
	info, at, err := t.p.Switch(t, t.MemoryManager(), t.Arch(), t.rseqCPU)
	// A plain store: only this goroutine writes it, the ticker tolerates a
	// stale value (ADR 0064).
	t.sentryEntries.StoreRelaxed(t.sentryEntries.RacyLoad() + 1)
	if t.entrySkip--; t.entrySkip < 0 {
		t.startEntrySample()
	}
	if ProfStats {
		o := 4
		switch err {
		case nil:
			o = 0
		case platform.ErrContextInterrupt:
			o = 1
		case platform.ErrContextSignal:
			o = 2
		case platform.ErrContextCPUPreempted:
			o = 3
		}
		profRecordSwitch(o, profNow()-profT0)
	}
	t.accountTaskGoroutineLeave(TaskGoroutineRunningApp)
	region.End()

	if clearSinglestep {
		t.Arch().ClearSingleStep()
	}
	if t.hasTracer() {
		if e := t.p.PullFullState(t.MemoryManager().AddressSpace(), t.Arch()); e != nil {
			t.Warningf("Unable to pull a full state: %v", e)
			err = e
		}
	}

	switch err {
	case nil:
		// Handle application system call.
		return t.doSyscall()

	case platform.ErrContextInterrupt:
		// Interrupted by platform.Context.Interrupt(). Re-enter the run
		// loop to figure out why.
		return (*runApp)(nil)

	case platform.ErrContextSignal:
		// Looks like a signal has been delivered to us. If it's a synchronous
		// signal (SEGV, SIGBUS, etc.), it should be sent to the application
		// thread that received it.
		sig := linux.Signal(info.Signo)

		// Was it a fault that we should handle internally? If so, this wasn't
		// an application-generated signal and we should continue execution
		// normally.
		if at.Any() {
			faultCounter.Increment()

			region := trace.StartRegion(t.traceContext, faultRegion)
			addr := hostarch.Addr(info.Addr())
			var profF int64
			if ProfStats {
				profF = profNow()
			}
			err := t.MemoryManager().HandleUserFault(t, addr, at, hostarch.Addr(t.Arch().Stack()))
			if ProfStats {
				k := "sentry fault: handled, "
				if err != nil {
					k = "sentry fault: not handled (signal), "
				}
				profkeys.Count(k+at.String(), profNow()-profF)
			}
			region.End()
			if err == nil {
				// The fault was handled appropriately.
				// We can resume running the application.
				t.memCgWaitSince = 0
				t.commitFloorWaitSince = 0
				return (*runApp)(nil)
			}

			// The fault needs a new memory-file extent below the host commit floor
			// (gvisor-windows ADR 0074): wait for the floor to clear, then kill the
			// faulting thread group as on a real commit failure.
			if err == pgalloc.ErrCommitFloor {
				if t.waitForCommitFloor() {
					return (*runApp)(nil)
				}
				golog.Printf("Killed: below the host commit floor for %v, a fault at %#x: %s, pid %d", commitFloorMaxWait, addr, t.Name(), t.TGIDInRoot())
				t.tg.SendSignal(SignalInfoPriv(linux.SIGKILL))
				return (*runApp)(nil)
			}

			// The fault hit memory.max of the task's memory cgroup: the OOM
			// killer is running. Wait for it instead of failing the access.
			if err == pgalloc.ErrMemCgLimit && t.waitForMemCgOOM() {
				return (*runApp)(nil)
			}

			// The host cannot back the memory (gvisor-windows: out of commit): the
			// faulting process is killed, as by an OOM kill, and the Sentry goes on.
			if err == pgalloc.ErrHostCommit {
				// (Go's log: the engine log keeps it, where the Sentry's warnings are not
				// written; a stuck engine at the commit edge is classified from it.)
				golog.Printf("Killed: the host cannot back the memory of a fault at %#x (out of commit): %s, pid %d", addr, t.Name(), t.TGIDInRoot())
				t.tg.SendSignal(SignalInfoPriv(linux.SIGKILL))
				return (*runApp)(nil)
			}

			if ProfStats && at.Execute && addr < 0x10000 { // (probe only)
				t.probeNullCall(addr)
			}
			if ProfStats && !at.Execute && addr < 0x1000000 && probeLowN.Load() < 3 { // (probe only)
				t.probeLowFault(addr)
			}

			// Is this a vsyscall that we need emulate?
			//
			// Note that we don't track vsyscalls as part of a
			// specific trace region. This is because regions don't
			// stack, and the actual system call will count as a
			// region. We should be able to easily identify
			// vsyscalls by having a <fault><syscall> pair.
			if at.Execute {
				if sysno, ok := t.image.st.LookupEmulate(addr); ok {
					return t.doVsyscall(addr, sysno)
				}
			}

			// The platform's code describes the host or hardware fault, not our
			// vmas (KVM reports every write or instruction fetch as SEGV_ACCERR).
			// Derive it from the vma lookup like Linux's do_user_addr_fault():
			// bad_area_nosemaphore() or bad_area_access_error().
			if sig == linux.SIGSEGV {
				switch err {
				case linuxerr.EPERM:
					info.Code = linux.SEGV_ACCERR
				case linuxerr.EFAULT:
					info.Code = linux.SEGV_MAPERR
				}
			}

			if sig == linux.SIGSEGV && t.tg.sigsegvLockCount.Load() != 0 {
				t.tg.signalHandlers.mu.Lock()
				if t.tg.sigsegvLockCount.Load() != 0 {
					t.Infof("Pausing execution due to SigsegvLock")
					t.beginInternalStopLocked((*sigsegvLockStop)(nil))
					t.tg.signalHandlers.mu.Unlock()
					return (*runApp)(nil)
				}
				t.tg.signalHandlers.mu.Unlock()
			}

			// Faults are common, log only at debug level.
			t.Debugf("Unhandled user fault: addr=%x ip=%x access=%v sig=%v err=%v", addr, t.Arch().IP(), at, sig, err)
			t.DebugDumpState()

			// Continue to signal handling.
			//
			// Convert a BusError error to a SIGBUS from a SIGSEGV. The
			// address stays the same; the code is BUS_ADRERR, as Linux
			// reports for a file mapping past EOF (mm/fault: do_sigbus) and
			// for a userfaultfd-registered page (ART's handler checks it).
			if _, ok := err.(*memmap.BusError); ok {
				sig = linux.SIGBUS
				info.Signo = int32(linux.SIGBUS)
				info.Code = linux.BUS_ADRERR
			}
		}

		switch sig {
		case linux.SIGILL, linux.SIGSEGV, linux.SIGBUS, linux.SIGFPE, linux.SIGTRAP:
			// Synchronous signal. Send it to ourselves. Assume the signal is
			// legitimate and force it (work around the signal being ignored or
			// blocked) like Linux does. Conveniently, this is even the correct
			// behavior for SIGTRAP from single-stepping.
			t.forceSignal(linux.Signal(sig), false /* unconditional */)
			t.SendSignal(info)

		case platform.SignalInterrupt:
			// Assume that a call to platform.Context.Interrupt() misfired.

		case linux.SIGPROF:
			// It's a profiling interrupt: there's not much
			// we can do. We've already paid a decent cost
			// by intercepting the signal, at this point we
			// simply ignore it.

		default:
			// Asynchronous signal. Let the system deal with it.
			t.k.sendExternalSignal(info, "application")
		}

		return (*runApp)(nil)

	case platform.ErrContextCPUPreempted:
		// Ensure that rseq critical sections are interrupted and per-thread
		// CPU values are updated before the next platform.Context.Switch().
		t.rseqPreempted = true
		return (*runApp)(nil)

	default:
		// What happened? Can't continue.
		t.Warningf("Unexpected SwitchToApp error: %v", err)
		t.PrepareGroupExit(linux.WaitStatusTerminationSignal(linux.SIGKILL))
		return (*runExit)(nil)
	}
}

// assertTaskGoroutine panics if the caller is not running on t's task
// goroutine.
func (t *Task) assertTaskGoroutine() {
	if got, want := goid.Get(), t.goid.Load(); got != want {
		panic(fmt.Sprintf("running on goroutine %d (task goroutine for kernel.Task %p is %d)", got, t, want))
	}
}

// GoroutineID returns the ID of t's task goroutine.
func (t *Task) GoroutineID() int64 {
	return t.goid.Load()
}

// waitGoroutineStoppedOrExited blocks until t's task goroutine stops or exits.
func (t *Task) waitGoroutineStoppedOrExited() {
	t.goroutineStopped.Wait()
}

// WaitExited blocks until all task goroutines in tg have exited.
//
// WaitExited does not correspond to anything in Linux; it's provided so that
// external callers of Kernel.CreateProcess can wait for the created thread
// group to terminate.
func (tg *ThreadGroup) WaitExited() {
	tg.liveGoroutines.Wait()
}

// Yield yields the processor for the calling task.
func (t *Task) Yield() {
	t.yieldCount.Add(1)
	t.tg.yieldCount.Add(1)
	runtime.Gosched()
}

// memCgFaultWait is the interval at which a task whose fault hit memory.max
// retries it; memCgFaultMaxWait bounds the wait in case the OOM killer finds
// nothing to kill.
const (
	memCgFaultWait    = 10 * time.Millisecond
	memCgFaultMaxWait = 10 * time.Second
)

// waitForMemCgOOM sleeps for a short interval, interruptible, so that a
// SIGKILL from the memory cgroup OOM killer is taken. It returns false once the
// wait has gone on for memCgFaultMaxWait, and the caller delivers the fault.
//
// Preconditions: The caller must be running on the task goroutine.
func (t *Task) waitForMemCgOOM() bool {
	now := time.Now().UnixNano()
	if t.memCgWaitSince == 0 {
		t.memCgWaitSince = now
	} else if now-t.memCgWaitSince > int64(memCgFaultMaxWait) {
		t.memCgWaitSince = 0
		return false
	}
	// The wait is memory pressure stall time (/proc/pressure/memory).
	start := time.Now()
	t.BlockWithTimeout(nil, true, memCgFaultWait)
	psi.Stall(psi.Memory, start, time.Now())
	return true
}

// commitFloorWait is the interval at which a task whose fault needs a new
// extent below the host commit floor retries it; commitFloorMaxWait bounds the
// wait.
const (
	commitFloorWait    = 100 * time.Millisecond
	commitFloorMaxWait = 10 * time.Second
)

// waitForCommitFloor sleeps for a short interval, interruptible (a SIGKILL is
// taken), and returns true so that the fault is retried; false once the wait has
// gone on for commitFloorMaxWait.
//
// Preconditions: The caller must be running on the task goroutine.
func (t *Task) waitForCommitFloor() bool {
	now := time.Now().UnixNano()
	if t.commitFloorWaitSince == 0 {
		t.commitFloorWaitSince = now
	} else if now-t.commitFloorWaitSince > int64(commitFloorMaxWait) {
		t.commitFloorWaitSince = 0
		return false
	}
	// The wait is memory pressure stall time (/proc/pressure/memory).
	start := time.Now()
	t.BlockWithTimeout(nil, true, commitFloorWait)
	psi.Stall(psi.Memory, start, time.Now())
	return true
}
