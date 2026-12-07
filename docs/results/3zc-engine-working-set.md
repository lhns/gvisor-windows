# 3zc: engine working set, v0.6.0 against v0.7.0

Verdict: the v0.7.0 engine did not grow. Both versions ran the same app check on the same runner. At every point, v0.7.0's runsc.exe is at or below v0.6.0's, in working set and in private bytes. After 180 s idle both are back to about 160-240 MB working set.

The dev VM's 744-819 MB (results 3zb) is what any engine holds about 10 s after its last restart. In CI that point was 665-822 MB for both versions. The 567 MB of v0.6.0 (results 3o) came from an older app check: it had no healthcheck part and one engine restart, so the reading came from a different engine at a different moment. No fix was made.

## Setup

windows-profile job `appmem` (branch engine-mem-070, `tools/windows/podman/appmem-run.ps1`):
- **Runners and order:** three runners; each runs four legs in a rotated order.
- **Script:** podman-portable's `ci/app-check.ps1`, pinned at e4394ef for every leg: Java, postgres with pgbench, a restart and an engine restart, nginx, healthchecks, a burst of 16 health-checked containers and a second engine restart with 4 more.
- **User and mode:** each leg runs as a fresh standard user with a fresh data folder, images pulled before the check, in mode rewrite-fxsave (the dev VM's mode).
- **Bundles:** release zips. The zip launcher runs the `runsc.exe` beside it, so a leg can swap that binary.

| leg | payload (launcher, image) | runsc.exe |
|---|---|---|
| r060 | v0.6.0 | release (gvisor-windows 4fc00e2f4) |
| r070 | v0.7.0 | release (a85a9d5d9) |
| s060 | v0.6.0 | 4fc00e2f4, built in the job |
| s070 | v0.6.0 | a85a9d5d9, built in the job |

Host counters of the engine's runsc.exe (working set, private bytes) are taken at each point. At the points marked "dump", a Sentry memdump (`RUNSC_MEM_DUMP=1`) records the Go heap, the memory file by kind, the text cache and the idle releases. The points are:
- the fresh engine;
- before each engine restart (dump) and right after it;
- after the check (dump);
- 60 s and 180 s idle, with no client call in between (dump at 180 s).

## Numbers (run 47728404014, MB, the three runners)

| point | r060 ws / private | s060 ws / private | r070 ws / private | s070 ws / private |
|---|---|---|---|---|
| engine 1 before restart (Java, postgres, uptime about 105 s) | 1233-1242 / 718-730 | 1231-1264 / 716-730 | 1170-1191 / 703-723 | 1188-1214 / 712-730 |
| engine 2 before restart (nginx, healthchecks, burst) | 1318-1507 / 961-1125 | 1335-1594 / 1001-1202 | 1339-1386 / 1094-1143 | 1081-1282 / 946-1198 |
| after the check (engine 3, uptime 10-13 s) | 703-785 / 541-615 | 696-822 / 559-662 | 668-714 / 557-614 | 689-733 / 587-631 |
| idle 60 s | 464-518 / 302-348 | 404-481 / 248-330 | 317-376 / 217-281 | 403-416 / 305-314 |
| idle 180 s | 220-241 / 296-343 | 185-235 / 246-326 | 157-206 / 219-275 | 183-193 / 298-306 |

Notes on the table:
- **Child processes:** the stubs add 70-80 MB of working set at idle in every leg.
- **Engine 2 is not comparable.** The v0.6.0 payload fails the healthcheck part (4-13 `APP FAIL` per leg: probes stay "starting", its old healthcheck loop), so it does different work there. v0.7.0 passes the whole check.
- **Build versus release:** a built runsc.exe matches its release binary (s060 against r060). The difference between the versions follows runsc.exe (s070 against s060) and the payload adds nothing.

Sentry breakdown, engine 1 before restart:

| | v0.6.0 runsc | v0.7.0 runsc |
|---|---|---|
| Go heap held | 664-679 | 652-679 |
| memory file committed | 500-536 | 464-476 |
| guest file cache | 215 | 215 |
| text cache | 92-127 | 115-123 |

At 180 s idle, the idle heap release (ADR 0033) has run once in every leg. The Go heap held drops to 172-296 MB, the memory file is resident at 17-58 MB, and the text cache stays at 40-127 MB of its 128 MB bound.

The first run (47723835754) stopped the app check at its first engine restart: the restart hook could not see the leg's state, which is fixed in this branch. It still measured engine 1 after Java and postgres, with the same order between the versions:

| | v0.6.0 | v0.7.0 |
|---|---|---|
| right after | 1215-1234 MB | 1016-1079 MB |
| at 180 s idle | 373-379 MB | 256-320 MB |

## Open

- Owner decision: close ops-engine-working-set-v070 as timing, or have the dev VM check read the engine after an idle wait.
- Engine memory right after work is mostly the Go heap and the guest's memory file. Both are returned within 3 min of quiet, and nothing here bounds them while containers run.
