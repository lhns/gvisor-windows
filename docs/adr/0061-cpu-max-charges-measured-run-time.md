# 0061. cpu.max charges the time a task ran, not a tick per running task

- Status: Proposed (worker, 2026-12-15)
- Date: 2026-12-15
- Changes: ADR 0038's tick throttle (the path of platforms without CPU groups, i.e. systrap on Linux) in how a cgroup is charged; the throttle itself, the periods and the carried overshoot stay.

## Context
- On the Linux engine a container with `--cpus 0.5` got 0.40 cores with one busy process and 0.33 with four (podman-portable run 47218246948, limits-linux; `nr_throttled` 141 and 67 in 14 s); Windows, capped by job objects, is within 3 %. Linux's CFS holds the cap.
- The CPU clock ticker charged `tickElapsed` (about 10 ms) to each task it found running at a tick. That is unbiased only when a task's running is independent of the tick's phase, and under a cap it is not:
  - A throttled cgroup's tasks wake together when a period ends, at a random point of a tick, and the next tick charges each a whole tick for the part it ran.
  - When nothing ran the ticker stopped; the wake that restarted it was charged a whole tick at once (`lastTick = now - ClockTick`, and the tick timer had already fired), before the woken tasks had run at all.
  - So a cgroup used up its quota early in each period: the overcharge is about half a tick to a tick per task per period against a 50 ms quota, which matches 0.40 (one task) and 0.33 (four).

## Decision
- Each task records when its goroutine starts running (leaving a blocked, stopped or not-yet-started state) and adds each finished running stretch to a total, with `gohacks.Nanotime` (the runtime's monotonic clock). Running means `TaskGoroutineRunningSys` or `RunningApp`, the states the ticker counted before.
- Each tick charges every task its run time since the previous charge (the total plus the current stretch, minus what was charged), whether it is running at the tick or not. The `cpu.max` throttle, the period timer and the debt carried into the next period are unchanged.
- The state fields are not saved; after a restore the count starts at 0.

## Consequences
- A capped container gets its cap within the ±10 % the Windows check uses; limits-linux gates `cpu-cap-*` both ways now (was: only not above 110 %).
- Run time is wall time in a running state, not host CPU: a task the host kernel does not schedule (more busy tasks than host CPUs) is still charged, as before. A container under a cap leaves the host CPUs to others, so this matters only for caps near the host's size.
- Cost: one monotonic clock read when a task blocks and one when it wakes (not on the system call path, which stays in `RunningApp`/`RunningSys` transitions that do not touch it), and a few atomic loads per task per tick in the ticker, which already walks every task. On Windows the charge is computed too, but a cgroup with a CPU group (job) is not charged (ADR 0038).
- `cpu.stat` `usage_usec` still comes from the sampled task CPU clocks; it is not changed here.
