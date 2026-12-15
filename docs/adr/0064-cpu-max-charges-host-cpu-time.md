# 0064. cpu.max charges host CPU time on systrap: the stubs' and a share of the Sentry's

- Status: Proposed (spike on branch cpu-charge-cputime; owner decided to charge real CPU time)
- Date: 2026-12-15
- Changes: ADR 0061 for capped tasks on systrap (what a task is charged); the throttle, periods and carried debt (ADR 0038) stay. Other platforms, and Windows (job objects), keep ADR 0061.

## Context
- ADR 0061 charges a task the wall time it is in a running state. One busy process then gets its cap (0.529 to 0.545 cores for 0.5), but four get 0.445 to 0.476 for 0.5 and 1.31 to 1.365 for 1.5 (podman-portable ci 49516087527, 49563831990, limits-linux): they burst together and are on a CPU only about 87 % of the time they are charged.
- On systrap, application code runs in stub processes: per address space a syscall thread and sysmsg threads, the latter cloned without `CLONE_THREAD`, so each is a thread group leader of its own. They are in the Sentry's pid namespace, and Linux lets any process read the CPU clock of a thread group leader there (`clock_gettime` with `MAKE_PROCESS_CPUCLOCK(pid, CPUCLOCK_SCHED)`, no permission check). The Sentry's seccomp filter allows `clock_gettime` with any arguments.
- The Sentry's own work for a task (system calls, and the dispatcher spinning for the stubs inside `Switch`) is host CPU too, but per-task it cannot be measured: task goroutines move between OS threads, so thread CPU clocks do not follow them.

## Decision
- Each tick, for every task that ran since the previous tick and whose cgroup has a quota charged by the throttle (`CPUQuotaCharged`: a `cpu.max` quota on it or an ancestor, no CPU group), the ticker charges:
  - the host CPU time of the stub processes of its address space since the previous read (`platform.AppCPUClock`, systrap: one `clock_gettime` per stub process; the first task of an address space read in a tick takes the whole delta), plus
  - its share of the Sentry process's host CPU time since the previous tick (`platform.SentryCPUClock`, `CLOCK_PROCESS_CPUTIME_ID`), split over all tasks that ran by their ADR 0061 run time. While a task charged this way exists the Sentry's clock is read every tick, also when none of them ran (throttled), and again when the ticker resumes after it stopped, so a delta covers one tick of running.
- A stub's first read after it was created or recycled, a task's first read after it became capped, and the Sentry's first read after a tick without one only set the baseline.
- Without these clocks (other platforms, Windows) or when a read fails, the task is charged its run time as in ADR 0061.
- Tasks of cgroups without a quota are not charged and no clock is read for them. Nothing is added to the system call or block/unblock path.
- `cpu.stat` of a cgroup charged this way shows `charge_app_usec`, `charge_sentry_usec`, `charge_wall_usec` (what ADR 0061 would have charged) and `charge_clock_errors`.

## Consequences
- Results (podman-portable ci 49577729230, limits-linux, all capped rows gated 90-110 %, green; `charge_clock_errors` 0 and `charge_app_usec` above 0 in every capped row): cores of host CPU for `--cpus` 0.5 / 1.5 with 1 process 0.523 / 1.040 (1.5 wanted 1), 2 processes 0.523 / 1.519, 4 processes 0.531 / 1.598; a getppid loop under 0.5 gets 0.522, of whose charge the Sentry's share is 3.40 s of 7.03 s. Red reference with ADR 0061 only (ci 49571733759): 0.533 / 1.047, 0.552 / 1.483, 0.467 / 1.352. The closest row is 4 x 1.5 at 106.5 %. With the final code (ADR 0065 changed the ticker; ci 49588839220, all modes, green): 0.504 / 1.048, 0.539 / 1.541, 0.509 / 1.517, getppid loop 0.499; clock errors 0. Uncapped rows of the same run against ci 49586126570 (ADR 0061 only, same script, another runner): cpu-free WORK 626029 / 1114893 / 1303938 against 383177 / 660068 / 623737, sys-free-1 20.83M against 13.76M getppid calls; not slower (runners differ, so not a precise ratio); hcidle-linux pairs 49596575224, 49596594978 against 49596585300, 49596604839.
- Cost: per tick and capped task, one `clock_gettime` per stub process of its address space (1 plus its sysmsg threads) and a cgroup walk; one `clock_gettime` per tick and per ticker resume for the Sentry, only while a capped task exists. Uncapped tasks: one cgroup walk of atomic loads per tick in the ticker, nothing else.
- The Sentry's share is apportioned, not measured per task: with capped and uncapped containers busy in one Sentry, a capped one is charged for Sentry work by run time, so a compute-bound container pays for some of a syscall-heavy neighbour's Sentry time and vice versa. With one busy container it is exact.
- Tasks of one address space in different cgroups (threaded cgroups, a vfork child moved before exec) are charged the stub's time by whichever is read first.
- A new thread (not yet marked capped) that is the first task of its address space read in a tick discards the stub's delta for that tick.
- A stub read races its recycling: no reference is taken (one could race the pool's `InitRefs`), so after a release one read may see another address space's stubs.
- `usage_usec` is unchanged here (sampled task CPU clocks); ADR 0065 takes it from these clocks for capped cgroups.
