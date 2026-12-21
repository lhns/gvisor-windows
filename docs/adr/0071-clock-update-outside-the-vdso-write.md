# 0071. The clock update runs outside the vDSO write block

- Status: Accepted (owner, 2026-12-21); supersedes the proposed ADR 0070
- Date: 2026-12-20
- Changes: `Timekeeper.update` samples and updates the calibrated clocks before the vDSO parameter page's write block and keeps them locked until the block ends; the block holds only the copy of the parameters. Supersedes the priority change proposed as ADR 0070 (branch stub-spin-livelock, not merged: it cost 1.2 to 1.5x on pgbench).

## Context

The vDSO's clock read retries without a system call while the parameter page's sequence count is odd, and `VDSOParamPage.Write` kept it odd for the whole clock update (`CalibratedClocks.Update`: three clock mutexes, contended by every Sentry time read, and host clock sampling). Upstream does this on purpose: the Sentry's clocks and the vDSO's must change together, or one could run ahead of the other. On Linux the update is fast and the writer is never starved by its readers. On Windows the guest threads run at the Sentry's priority: under heavy exec load (podman-portable cleanstorm, about 1,400 processes) hundreds of readers spun on one odd count, the writer got no CPU, and the engine wedged for good (node platform-stub-spin-under-exec-load). Captured: every hot thread in the vDSO loop with the page count odd (0x911, 0x8f1) and unchanged for seconds, each write's window open for seconds to minutes (cleanstorm-prio0 50650402820).

## Decision

- `CalibratedClocks.UpdateHold` locks the clocks, samples and installs the new parameters, and returns with the locks held. `VDSOParamPage.WriteHeld` maps the page, calls it, opens the write block, copies the parameters, closes the block, then unlocks, on every path (errors and panics too).
- While the clocks are held nothing in the Sentry can read them (`GetTime` waits), so the Sentry never uses parameters the vDSO does not have: upstream's property is kept.
- Nothing between the lock and the unlock reads a clock or takes a lock; the page is mapped before the clocks are locked, so no memory-file lock is taken under them. Clocks without `UpdateHold` (tests) are updated inside the block as before.

## Consequences

- The write block is the copy of a few dozen bytes. The engine no longer wedges for good under the exec storm: in podman-portable cleanstorm without this change 2 of 3 jobs stayed wedged in this livelock (50650402820); with it, the stalls end by themselves within minutes.
- The spin is not gone. A writer held inside the short block (descheduled among hundreds of same-priority spinners, or stalled at the host's commit limit) still leaves readers spinning: cleanstorm 50684691637 native, at the memory edge (commit 31,863 of 32,650 MB), caught 3 hot threads in the vDSO loop on the odd count 0x98d, unchanged across 2 s, with stubs at 4 cores and runsc at 0; the engine recovered within 240 s. The real fix is a bound on the readers (fall back to `clock_gettime` after N retries), node platform-vdso-reader-bound; it needs the vDSO sources.
- Sentry time reads wait for the clock update itself (as before, behind the write locks), not longer.
- Gates: windows-sentry 50664683629 (the new tests), merge speed gate 50664686759 PASS, full ci 50701336552. The other cleanstorm stalls on this change (50664690222, 50664693388, 50684688358, 50684691637) were host commit exhaustion (node platform-stub-commit-per-process).
