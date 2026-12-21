# 0072. The vDSO's clock read gives up on a held write and makes the system call

- Status: Proposed
- Date: 2026-12-21
- Changes: the vDSO is built from source in this tree (`vdso/`, upstream's sources at google/gvisor b5452935c) instead of taken from upstream's go branch; its four clock loops retry at most 1000 times on an odd or changing parameter count, then make `clock_gettime`.

## Context

The vDSO's clock read retries without a system call while the parameter page's sequence count is odd. ADR 0071 shrank the Sentry's write to a copy, but a writer can still be held inside it (descheduled among hundreds of same-priority guest threads, or stalled at the host's commit limit), and every reader then spins: cleanstorm 50684691637 caught 3 hot threads on the odd count 0x98d for seconds; the engine recovered within 240 s but spent the cores meanwhile. The fix is in the guest-side code, the vDSO, whose sources were not in this tree: upstream's go branch ships it prebuilt (`pkg/sentry/loader/vdsodata/vdso_amd64.so`, built by upstream's Bazel rule with Ubuntu 22.04's g++ 11.4).

## Decision

- `vdso/` holds upstream's sources from the base of the last upstream merge; `vdso/build.sh` compiles them with upstream's flags in `ubuntu:22.04`. The committed `vdso_amd64.so` is that build: job `vdso` of windows-sentry-guests (also in ci) compares them, and checks that the recipe still reproduces upstream's own binary from upstream's unchanged sources (run 50710656975: identical but for the build id and one character of `.comment`, the g++ package's revision, `~22.04.5` now against `~22.04.3`; the check ignores those two). arm64 keeps upstream's binary.
- Each clock loop (realtime, monotonic, boottime, monotonic raw; `gettimeofday` and `time` use realtime) counts its retries on the retry edge only; past 1000 (18.5 µs on a GitHub runner, vdsotest) it returns `clock_gettime(clock)` through the existing fallback. The first pass is unchanged apart from the counter's register (`r12`, set and saved); the page address stays in `rcx`, and the fallback jumps to the `mov $228,%eax` of the existing fallback block, so the rewrite modes patch it as before.
- Consistency: `Timekeeper.update` holds the Sentry's clocks locked from before the write block until after it (ADR 0071, `VDSOParamPage.WriteHeld`, `CalibratedClocks.UpdateHold`). The system call reaches `CalibratedClock.GetTime`, which waits on the clock's lock until the write has ended and then computes with the parameters the write published. A reader that falls back gets what a spinning reader would have computed after the write, a little later: time does not go backwards, and no reader uses parameters the Sentry does not.

## Consequences

- No guest thread spins on a held write longer than the bound; it blocks in the Sentry instead. The normal path is unchanged (vDSO without traps: no fallback in 1e6 reads).
- An upstream change to the vDSO now conflicts with ours in the binary: an upstream merge that brings a new `vdso_amd64.so` must port the source change into `vdso/` and rebuild; job `vdso` fails until it does. A toolchain change in Ubuntu 22.04's g++ shows as a failure of the recipe check.
- The hot-thread probe of podman-portable's cleanstorm reads the count at `rcx`: the new loop keeps the page address there, so the probe still sees a spinning reader.
- Tests: vdso/test/vdsotest.c (Linux, job vdso) holds the count odd: every entry returns the host's clock through the system call; the old binary spun until the 10 s alarm (run 50710656975). Guest `vdso hold` under `sentryguest -vdsohold=300ms` (every write held open, clocks locked) in all legs: CLOCK_MONOTONIC never goes back across the fallback, and clock_gettime traps beyond the guest's direct calls; with the old binary 0 fallbacks (red, 50710656975).
- Gates: (pending: ci, merge speed gate, cleanstorm repeats).
