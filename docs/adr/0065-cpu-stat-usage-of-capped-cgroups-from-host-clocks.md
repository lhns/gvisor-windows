# 0065. cpu.stat usage of a capped cgroup comes from host CPU clocks

- Status: Proposed (owner decided to fix node engine-cpu-stat-usage from the clocks of ADR 0064)
- Date: 2026-12-15
- Changes: where `usage_usec`, `user_usec` and `system_usec` of `cpu.stat` come from for the tasks of capped cgroups, on Linux (systrap) and Windows (winstub job objects). The tick-sampled task CPU clocks stay for everything else (`/proc`, `getrusage`, uncapped cgroups).

## Context
- `usage_usec` is the sum of the tasks' CPU clocks, which the ticker advances by a whole tick for up to one running task per core. Under a cap that sample is biased: on Windows a task stalled by its job is still in `RunningApp` and is sampled as running; on Linux the samples miss what the throttle lets through between ticks.
- podman-portable sweep rows `cpu-cap-cgroup-*` (workloads 49571703257, `usage_usec` over 6 s): stock exact (0.496 to 1.5). Windows engine 0.93 for 0.5 with 1 process, 1.76 with 2, about 2.5 with 4, while the job holds them at about 0.51. Linux engine 0.507 and 0.522 for 0.5 with 1 and 2 processes, 0.247 with 4, 0.841 for 4 at 1.5.
- ADR 0064 already measures, per tick, the host CPU of a throttled task on systrap: its stub's CPU clock and its share of the Sentry's CPU clock by entries into the Sentry weighted by their sampled Sentry time.

## Decision
- A task whose CPU time is measured with host clocks in a tick is marked; its tick samples are subtracted from its cgroup's usage, and the measured time is added: the platform's part to `user_usec`, the Sentry's share to `system_usec`. Both are counted in the domain of the task's closest cpu controller, where its samples are, so parents stay the sum of their children and a task that changes cgroup keeps its history where it was.
- Linux (systrap): the tasks ADR 0064 charges with host clocks; what is charged is what is counted. A task charged run time because a clock failed keeps its samples.
- Windows (winstub): a task of a cgroup with a CPU group (job object, ADR 0038) is not charged, but each tick the job's accounted CPU since the previous tick (`QueryInformationJobObject` basic accounting, user plus kernel time, terminated stubs included) is split over the job's tasks that ran by their run time, and the Sentry's share is taken from `runsc.exe`'s `GetProcessTimes` as on Linux.
- Uncapped cgroups keep the samples: an exact source would need clock reads for every task, which ADR 0064 keeps off them.

## Consequences
- Results: to be filled in from the sweep rows `cpu-cap-cgroup-*`, gated at 90 to 110 % on the engines.
- Cost, only for capped cgroups' tasks, all in the ticker: on Windows one `QueryInformationJobObject` per job with a task that ran and one `GetProcessTimes` per tick; on both, a cgroup lookup and an atomic add per sampled tick of such a task. Reading `cpu.stat` adds four atomic loads per controller.
- The samples are subtracted per tick and the clocks are read per tick, so the switch at `cpu.max` (or a job) being set or cleared on a running container is continuous: the usage before stays sampled, the usage after is measured.
- On Windows the job's time is split by run time between its tasks; only the cgroup's total is exact. A capped cgroup inside a capped cgroup: the outer job also accounts the inner one's stubs, so the outer's own tasks are counted the inner stubs' time too (when both have tasks running). The time of a stub before it joined the job (until its task first returns to application code) is outside it.
- The Sentry's share has ADR 0064's limits: apportioned over all tasks by entries into the Sentry weighted by their sampled Sentry time per entry, exact with one busy container. (Apportioned by run time first, a job-stalled task, in a running state for its whole wall time, took almost all of the engine's Sentry work: sweep 49596566466.)
- Open: the measured and excluded counters are not saved, but the task clocks and the controllers' usage are; after a restore a capped cgroup's usage falls back to its raw samples and can go backwards once. Unverified on Windows: a task counted in `nr_job_stuck` (its stub is in another job, its samples are excluded, its time counted in the other job's cgroup).
