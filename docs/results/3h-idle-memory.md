# 3h: returning the free heap when the engine is quiet

Verdict: returning the free heap once the Sentry has allocated under 1 MB/s for two 5 s windows takes an engine 30 s after seven postgres starts to the floor a forced release reaches (in the same engine, release off, 1008 to 625 MB working set in rewrite-fxsave, 627 to 482 MB natively; with the release on, 511 and 544 MB), and after a small container to 0.31 to 0.33 GB instead of 0.44 to 0.48 GB. No pgstart, fsync or app row moved beyond run-to-run spread, but `stage2-check.py` failed in both appspeed runs (1 and 2 FAIL), all on postgres time-to-ready right after the pull in the rewrite modes, which also exceeded 3x with the release off; no measured row ran right after a release, so that case is open.

Node: `platform-idle-memory-return`. Branch `idle-memory`, ADR 0033.

## Current state, measured again

The 1.4 GB of results 1v was fixed there (0.4 to 0.5 GB idle after the start). Run [46658263060](https://github.com/lhns/gvisor-windows/actions/runs/46658263060) without the release: 0.28 GB started, 0.39 to 0.47 GB after the first container, 0.44 to 0.48 GB idle after a container of 1500 execs and 5000 files. Linux runsc's Sentry in the same job: 85 MB RSS. The 1.0 to 1.2 GB appears after heavier work: after seven postgres starts, 1.0 to 1.2 GB (rewrite-fxsave) and 0.63 to 0.69 GB (native) of working set.

## Why a kernel-idle trigger does not work

Upstream's one-shot release waits for the kernel to be idle for 250 ms; a first version of this lever waited for 5 s. In 46658263060 neither ever fired (`idle heap release: 0 times` at every point). The stack dump 150 s into the engine's life shows both waiters in their timed select, and a podman task in a 90 ms futex wait and another in an epoll wait with a timeout: the guest wakes several times a second, so the kernel is never idle that long.

Allocation is the signal instead: at rest the Sentry allocated 5 MB in 20 s, while a container of execs allocated about 3.5 GB in 8 s.

## Change

- `runsc/boot/idleheap_windows.go`: every 5 s (`RUNSC_IDLE_HEAP_RELEASE`, 0 off) read `/gc/heap/allocs:bytes` and `/memory/classes/heap/free:bytes`. Two windows in a row with at most 1 MB/s allocated, and at least 32 MB free: `FreeOSMemory` once, then not until a busy window. `winrunsc` starts it after the container runs. `TestIdleHeapLoop` (run by `windows-sentry`) checks one release per quiet period and none under 32 MB.
- memdump prints `idle heap release: N times, M MB`.
- `mem-run.ps1`: after `idle30`, a container of 1500 `/bin/true` and 5000 files, `after-work`, then `idle20` with `-free`; variants `erofs-norelease` and `erofs-rewrite-norelease`.
- `pgstart-run.ps1`: after the 7 runs, 30 s idle and a memdump `-free` (`idle30`); `IdleRelease=0` turns the release off for an arm.

## Engine memory (run 46666948834)

`runsc.exe` working set in MB (from the memdump; `-free` gives the floor at the last point):

| variant | started | first container | idle 30 s | after the work | idle 20 s | floor (`-free`) |
|---|---|---|---|---|---|---|
| erofs | 276 | 387 | 266 | 450 | 312 | 311 |
| erofs, release off | 278 | 406 | 421 | 442 | 442 | 313 |
| erofs-rewrite | 357 | 468 | 322 | 484 | 333 | 331 |
| erofs-rewrite, release off | 307 | 442 | 475 | 478 | 478 | 326 |

With the release the idle points sit at the floor: 2 releases (118 + 114 MB, and 136 + 79 MB).

## After seven postgres starts (same run, pgstart)

30 s after the last start; working set, Go heap in use, free heap held, memory file committed / resident:

| arm | working set | after `-free` | heap in use | held not returned | memory file |
|---|---|---|---|---|---|
| rewrite-fxsave | 511 MB | 511 | 226 | 242 | 200 / 175 |
| rewrite-fxsave, release off | 1008 MB | 625 | 406 | 719 | 230 / 195 |
| native | 544 MB | 543 | 231 | 244 | 242 / 212 |
| native, release off | 627 MB | 482 | 172 | 320 | 258 / 220 |

The release ran once in each arm with it on (222 MB and 85 MB) and never between the runs (`main7`: 0 times), so back-to-back starts are not slowed. Postgres time-to-ready (median of 7, raw over Linux runsc 2.35 s; CPU-loop ratio beside): rewrite-fxsave 7.35 s (3.13x, cpu 1.81x) against 7.42 s (3.16x, cpu 1.85x) with it off; native 5.73 s (2.44x, cpu 1.48x) against 6.00 s (2.55x, cpu 1.48x). Container fsync and fdatasync over the Windows flush: 0.97 to 1.14 on, 1.00 to 1.08 off. This runner pair (Windows CPU 1.5 to 1.8 times slower in the loop) puts the raw postgres row above 3x in both arms alike; the release does not move it.

## Apps (appspeed)

Two appspeed runs on the branch, with the release on (labels native, rewrite, rewrite-fxsave) and off (`-norel`, `RUNSC_IDLE_HEAP_RELEASE=0`) in one job each: [46674172531](https://github.com/lhns/gvisor-windows/actions/runs/46674172531) and [46686869027](https://github.com/lhns/gvisor-windows/actions/runs/46686869027) (arms in another order). Windows AMD EPYC 9V45, Linux AMD EPYC 7763; CPU-loop ratio over Linux runsc 0.58x to 0.68x.

| row (median of 3) | native on | native off | rewrite-fxsave on | rewrite-fxsave off | Linux runsc |
|---|---|---|---|---|---|
| postgres time-to-ready, first starts after the pull (s) | 5.41, 5.02 | 9.40, 7.52 | 9.92, 7.60 | 7.33, 8.85 | 3.25, 2.39 |
| postgres time-to-ready, steady (s) | 5.05, 4.43 | 4.31, 4.96 | 5.70, 5.38 | 5.52, 5.38 | 3.21, 2.44 |
| pgbench -S (tps) | 29522, 30301 | 30095, 29250 | 28362, 30010 | 28726, 27825 | 8235, 11294 |
| TPC-B synchronous_commit=off (tps) | 3983, 4041 | 3969, 3879 | 3563, 3575 | 3645, 3524 | 1403, 1831 |
| java -version (s) | 0.20, 0.19 | 0.20, 0.24 | 0.28, 0.29 | 0.28, 0.28 | 0.10, 0.08 |
| javac of Check.java (s) | 1.94, 1.82 | 1.78, 1.85 | 1.16, 1.26 | 1.18, 1.17 | 1.07, 0.94 |
| jshell -q (s) | 3.51, 3.02 | 2.94, 3.64 | 2.45, 2.32 | 2.10, 2.30 | 1.97, 1.76 |

- No row moves with the release beyond the spread between the two runs, in either direction. A third sample without the release: on `patch-cache` (no release code), run 46674219701 gave rewrite-fxsave 9.04 s on the after-pull row (2.78x over 3.25 s).
- No measured row followed a release: pgstart showed 0 releases between its runs, both pgstart arms took a `memdump -free` before the fsync sets, and appspeed prints no release count. The one point after a release is mem-run's work container (idle30 to after-work: 6.4 and 8.7 s with the release, 7.1 and 15.2 s without, on different runners). The cost of the first container after a quiet period is open.
- `stage2-check.py` gave 1 FAIL and 2 FAIL, all on postgres time-to-ready right after the pull in the rewrite modes: rewrite-fxsave 3.05x (9.92 s over 3.25 s, CPU-loop ratio 0.64x) in the first run; rewrite 3.78x and rewrite-fxsave 3.18x over a Linux runsc of 2.39 s in the second. The release-off arm of the same row was 2.26x and 3.70x. This is the row of results 3d that flips with the runner pair and with the pull's write-back, not an effect of the release: a release needs 10 s without allocation, and the first start follows the pull at once. Every other row passed in both runs.

## What is left

- Live heap: 160 to 400 MB after the postgres starts, mostly the scan cache (up to 256 MB of copied text) and the patched-text cache (results 3g). Linux runsc has neither. Bounding those is a separate lever.
- The memory file: 200 to 260 MB committed and 175 to 220 MB resident for about 110 MB in use (anonymous plus page cache). Where the difference sits (freed pages in partly used 2 MiB extents is a guess) was not traced; it is a separate lever (`pgalloc_host_windows.go`).

## Gates

On `762733a5a` (the code of the head): `windows-platform` 46674381152, `windows-sentry-guests` 46674421291, `windows-runsc` 46674461412, `podman-windows` (native, rewrite, rewrite-fxsave) 46674540596, all green; `windows-sentry` 46670694387 with `TestIdleHeapLoop` passing.
