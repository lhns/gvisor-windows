# 3zc: engine working set, v0.6.0 against v0.7.0

Verdict: in CI the v0.7.0 engine uses no more memory than v0.6.0's. Both ran the same app check on the same runner. The v0.7.0 working set is lower at every point measured, and its private bytes are equal within noise. Both give their memory back when idle, and v0.7.0 gives back more: its memory-file commit after 180 s idle is 148-158 MB against v0.6.0's 330-344 MB. The dev VM gap of results 3zb, 744-819 MB against 567 MB, does not reproduce. It is most likely the spread of a single reading taken the moment the check ends. No fix was made.

## Setup

windows-profile job `appmem` (branch engine-mem-070, `tools/windows/podman/appmem-run.ps1`). Each run uses three runners, and each runner runs four legs in a rotated order:
- **User:** each leg runs as a fresh standard user with a fresh data folder.
- **Images:** pulled before the check, so the dev VM's warm store is matched.
- **Mode:** rewrite-fxsave, the dev VM's mode.
- **Bundles:** release zips. The zip launcher runs the `runsc.exe` beside it, so a leg can swap that binary.

| leg | payload (launcher, image) | runsc.exe |
|---|---|---|
| r060 | v0.6.0 | release (gvisor-windows 4fc00e2f4) |
| r070 | v0.7.0 | release (a85a9d5d9) |
| s060 | v0.6.0 | 4fc00e2f4, built in the job |
| s070 | v0.6.0 | a85a9d5d9, built in the job |

Host counters of the engine's runsc.exe (working set, private bytes) are taken at each point. At the points marked "dump", a Sentry memdump (`RUNSC_MEM_DUMP=1`) records the Go heap, the memory file, the guest file cache, the text cache and the idle releases. The points are:
- the fresh engine;
- before each of the check's engine restarts (dump) and right after it;
- when the check ends (dump);
- 60 s and 180 s idle, with no client call in between (dump at 180 s).

## The dev VM's script (run 47734430488)

podman-portable `ci/app-check.ps1` at 8f0b227 is the same file as at v0.6.0. Its sequence:
1. Java, then postgres with pgbench and a container restart;
2. one engine restart, with postgres started again;
3. nginx with a restart.

The dev VM logs of results 3o (`=== engine: pid 13508 ws 567 MB`) and 3zb (744, 763, 780, 819 MB) come from this script; none has the later healthcheck part. The point the dev VM read is "check ends": engine 2, about 20 s after nginx answered. All 12 legs pass.

MB, three runners:

| point | r060 ws / private | s060 ws / private | r070 ws / private | s070 ws / private |
|---|---|---|---|---|
| engine 1 before the restart (uptime about 110 s) | 1216-1246 / 685-722 | 1209-1255 / 683-733 | 1174-1181 / 706-718 | 1202-1227 / 732-737 |
| check ends (engine 2) | 923-949 / 590-622 | 931-937 / 603-615 | 782-800 / 608-618 | 730-822 / 545-635 |
| idle 60 s | 597-636 / 277-308 | 587-644 / 282-310 | 444-446 / 310-315 | 418-452 / 279-313 |
| idle 180 s | 260-305 / 278-310 | 266-286 / 284-311 | 203-212 / 312-318 | 185-218 / 280-314 |

The child processes (stubs) add 100-107 MB of working set at 180 s idle in every leg.

| Sentry (dump) | v0.6.0 runsc | v0.7.0 runsc |
|---|---|---|
| engine 1 before restart: Go heap held | 630-682 | 655-686 |
| engine 1 before restart: memory file committed | 500-530 | 466-480 |
| engine 1 before restart: guest file cache | 215 | 215 |
| check ends: memory file committed | 328-344 | 194-200 |
| 180 s idle: memory file committed | 328-344 | 148-158 |
| 180 s idle: guest file cache | 50 | 0, evicted once when quiet (ADR 0038) |

The idle heap release (ADR 0033) ran once in every leg. The text cache stays within its 128 MB bound: 25-126 MB in both versions.

What the numbers show:
- **v0.6.0 against v0.7.0:** private bytes are equal within noise. The working-set and commit difference comes from runsc.exe, which s070 shows against s060 on the same payload.
- **Build against release:** a runsc.exe built in the job matches its release binary (s060 against r060).
- **Idle:** what v0.7.0 adds at idle (ADR 0038's file cache bound and section release) gives back about 180 MB of memory-file commit that v0.6.0 keeps.

## The current script (run 47728404014)

podman-portable `ci/app-check.ps1` at e4394ef adds healthchecks, a burst of 16 health-checked containers and a second engine restart. The v0.6.0 payload fails that part in every leg (4-13 `APP FAIL`, probes stay "starting"); v0.7.0 passes. The same order holds:
- **Check ends (engine 3, uptime 10-13 s):** working set r060 703-785 MB against r070 668-714 MB.
- **180 s idle:** working set r060 220-241 MB, private 296-343 MB, against r070 157-206 MB and 219-275 MB.
- **Engine 2 before its restart:** comparable only within one payload. There s060 has 1335-1594 MB working set and 1001-1202 MB private, against s070 1081-1282 MB and 946-1198 MB.

The first run (47723835754) stopped that check at its first engine restart: the restart hook could not see the leg's state, which is fixed in this branch. It still gives engine 1 after Java and postgres, plus 3 min idle:

| | v0.6.0 | v0.7.0 |
|---|---|---|
| working set, after the check | 1215-1234 MB | 1016-1079 MB |
| working set, 180 s idle | 373-379 MB | 256-320 MB |
| guest file cache at idle | 129 MB, kept | 129 MB, evicted when quiet |

## The dev VM readings

The scratchpad logs of the dev VM check, each one reading taken right after `APP PASS`, span 339-863 MB:

| reading | candidate |
|---|---|
| 339 MB | rc7, warm |
| 547 MB | the reserve candidate |
| 567 MB | v0.6.0 |
| 744-819 MB | v0.7.0 candidates |
| 860-863 MB | 043e401 |

In CI the same point spreads 730-949 MB between legs, and the order is the opposite of the dev VM's.

## Open

- Owner decision: close ops-engine-working-set-v070 as not reproduced, or have the dev VM check read the engine after an idle wait (60-180 s) rather than at the moment the check ends.
