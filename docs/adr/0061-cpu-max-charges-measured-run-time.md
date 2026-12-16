# 0061. cpu.max charges the time a task ran, not a tick per running task

- Status: Accepted (owner, 2026-12-15); first consequence corrected after the green run, same day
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
- One busy process gets its cap: 0.529 cores for 0.5, 1.057 for 1.5 with 1 wanted (podman-portable ci 49516087527 limits-linux; before: 0.392).
- Several busy processes still get less, because run time is wall time in a running state, not host CPU: four processes under a cap burst together and on a 4-vCPU runner are on a CPU about 87 % of the time they are charged for (4 x 1.5: unthrottled 37.5 % of the time, so 1.5 cores charged, 1.311 delivered; 4 x 0.5: 0.445; before: 0.959 and 0.292). This applies at any cap, not only near the host's size. Charging host CPU time instead (systrap stub processes' CPU clocks) would be a new decision.
- Cost: one monotonic clock read when a task blocks and one when it wakes (not on the system call path, which stays in `RunningApp`/`RunningSys` transitions that do not touch it), and a few atomic loads per task per tick in the ticker, which already walks every task. On Windows the charge is computed too, but a cgroup with a CPU group (job) is not charged (ADR 0038).
- `cpu.stat` `usage_usec` still comes from the sampled task CPU clocks; it is not changed here.
