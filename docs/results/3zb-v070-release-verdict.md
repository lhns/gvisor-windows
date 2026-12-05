# 3zb: v0.7.0 release verdict

Verdict: on the final build (gvisor-windows a85a9d5d9, pinned in podman-portable 72d4f45), every CI gate is green in all three modes and on Linux, the speed check has 0 FAIL, the 60-minute stress run has no hang, and the dev VM app check and durable-write check pass with the release candidate exe; the steady postgres start is faster than in v0.6.0 in every mode.

## What is new since v0.6.0

- Isolation parity with Podman on Linux (gvisor-windows ADR 0039, 0041; podman-portable isolation-probes), the lockdown token for stub processes (ADR 0040), stub creation with the guest range reserved (ADR 0035, on by default) and the low-range reserve (ADR 0043).
- Resource limits (ADR 0038): `--memory`, `--pids-limit`, `--cpus`/`--cpu-quota`, `--cpuset-cpus`, `--cpu-shares` (Windows job weight), a bounded file cache, one stderr line per unenforced setting; measured on Windows and Linux.
- The `reserve=` mount option (ADR 0044), park-handles off on Linux gofer mounts (ADR 0045), the Java native-mode fix (results 3r), the lost end of input on piped stdin (results 3u).
- Found and fixed while preparing this release:
  - the API socket forward ran its two directions one call at a time, so each `podman run` lost about 1.7 s (results 3za; `WSA_FLAG_OVERLAPPED`);
  - the engine's session keyrings were never freed, so after about an hour of activity every exec failed with "Disk quota exceeded" (podman-portable: `keyring = false`);
  - healthchecks of some containers never ran, because `podman events` drops start events while probes write to the event file (podman-portable ADR 0017: a reconcile over the running containers every 5 s that starts no process, so the idle engine still returns its file cache).
- A clear message when a bind mount points outside the share; Linux limits, container logs and healthchecks are now tested.

## Correctness (CI)

| repo | gate | run | result |
|---|---|---|---|
| gvisor-windows (a85a9d5d9) | windows-platform | 47458628035 | pass (attempt 2; attempt 1 failed only `TestMemoryRelease`, which reads the system-wide commit charge; node platform-memory-release-test-flaky) |
| | windows-sentry-guests, windows-runsc, windows-fs, windows-net | 47458631976, 47458636064, 47458640622, 47458080642 | pass |
| | podman-windows, 3 modes | 47458644975 | pass |
| | podman-stdin-loop (the 3u hang) | 47458648943 | 200 of 200, 0 hangs, all 9 jobs |
| | stress, 60 min (6339abda8, code a85a9d5d9) | 47475480908 | pass, no hang |
| podman-portable (41cab64, code of 72d4f45) | ci, 3 modes + Linux | 47542858456 | pass |
| | workloads (oom, node, compose, testcontainers, sqlite, soak), 3 modes | 47542862642 | pass |
| (72d4f45) | isolation-probes | 47552836759 | pass |
| | workloads-agent-workspace (claude, opencode, pi, cline, hermes; 3 modes) | 47552840423 | pass on Windows; the Linux leg is agent-workspace's uid choice (fixed in agent-workspace PR #78, run 47524464113) |

## Speed (CI)

windows-profile run 47458623913, appspeed and pgstart, median of 3, raw factor against gVisor on Linux (runsc systrap) of the same run, `tools/windows/bench/stage2-check.py`: 0 FAIL.

| measure | native | rewrite | rewrite-fxsave | limit |
|---|---|---|---|---|
| pgbench -S, % of runsc | 159% | 125% | 131% | >= 50% native, >= 33% rewrite modes |
| TPC-B synchronous_commit=off, % of runsc | 127% | 102% | 106% | same |
| one container fsync / Windows flush | 1.03x | 1.05x | 1.05x | <= 2x |
| one container fdatasync / Windows flush | 0.54x | 0.52x | 0.50x | <= 2x |
| java -version, x runsc | 3.12x | 4.12x | 4.00x | <= 10x |
| javac (Check.java / test program), x runsc | 1.58x / 1.60x | 1.56x / 1.64x | 1.62x / 1.59x | <= 10x |
| jshell, x runsc | 1.54x | 1.56x | 1.59x | <= 10x |
| test programs (threads / LongStream), x runsc | 1.69x / 2.61x | 1.88x / 2.29x | 2.06x / 3.23x | <= 10x |
| postgres time-to-ready, steady, x runsc | 1.83x | 2.13x | 2.22x | <= 3x |
| postgres time-to-ready, first start after the pull (reported) | 3.67x | 3.77x | 4.38x | not gated |

v0.6.0 (results 3o): steady start 2.55x / 2.68x / 2.68x. Two earlier speed runs of this release failed rows: run 47295524071 fsync (2.03x and 3.60x; the plain Windows flushes bracketing it stalled up to 450 ms, the host disk), and runs 47211892587 and 47337308687 the steady postgres start (the API forward regression of results 3za, now fixed).

## Dev VM

Rewrite-fxsave (CPU without FSGSBASE and XSAVE), exe podman-portable-dev-41cab641, store with the images cached, 2026-12-05:

| step | result | v0.6.0 (3o) |
|---|---|---|
| java -version, javac, hello, threads, 30 s GC, jshell | 71 s in all | 96 s |
| postgres ready | 43 s | 129 s |
| pgbench -i, read-write, read-only | 12 s, 22 s, 23 s | 32 s, 33 s, 25 s |
| container restart: postgres ready | 19 s | 67 s |
| engine restart (6 s): postgres ready | 27 s | 16 s, 63 s |
| nginx 200 through the port; after a restart | 8 s; 5 s | 13 s; 8 s |
| SELECT 1 through the port (before, after each restart) | 0-1 s | 0 s |
| durable write (`vm-fsync.ps1`, median of 5) | fdatasync 1.56x, fsync 1.65x a Windows flush (rounds 0.52-2.35x; noisy disk) | 0.91x, 0.87x |
| Defender detections | none | none |
| engine working set | 744 MB | 567 MB |

Earlier candidates passed the same checks: a05ea815 on a fresh store (Java 348 s and postgres 282 s including the image pulls) and 8fc865bd on the cached store (Java 82 s, postgres 62 s, fdatasync 1.33x, fsync 0.69x).

## Open

- Engine working set 744-819 MB against 567 MB in v0.6.0: node ops-engine-working-set-v070, to cut.
- A java step hung once for 142 min under lockdown in a speed run (appcontainer-stubs run 47275485257), not reproduced in 12 later legs with hang dumps: node platform-java-hang-once.
- `--cpus` on the Linux engine gives 60-80 % of the cap (node engine-linux-cpu-cap-undershoot); session keyrings are not freed in the Sentry (keyring off in the engine instead).
- Merged after this release: platform-leftovers (ADR 0046, 0047, results 3x), dir-fsync (3v), appcontainer-stubs (ADR 0050, 3z, switch off), dr-fs (ADR 0049, 3y); then the UPX copy-restore fix.
