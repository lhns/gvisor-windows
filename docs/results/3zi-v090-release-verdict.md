# 3zi: v0.9.0 release verdict

Verdict: one CI gate is red: an acceptance exec hung once in 38 Windows runs (0 of 35 on v0.8.0), cause not found; every other gate is green, the speed check has 0 FAIL and the 60-minute stress run has no hang; v0.9.0 ships with a known issue, a livelock under heavy exec load, also in v0.8.0.

App check on the owner's PC (rewrite-fxsave, the only fxsave coverage; 2026-12-20, candidate exe from ci 50420457736, fresh store; engine log: FP state fxsave, 512 bytes, mask 0x0; sandbox appcontainer): PASS, exit 0, no Defender detection.

Builds: podman-portable acda31ff46 (main), pinning gvisor-windows e0f430af0d. The owner decided on 2026-12-20 to release with the exec-load livelock as a prominent known issue, its fix the top item next, and to run the app check on the owner's PC before publishing.

**FP mode in CI:** every CI leg labelled rewrite-fxsave ran with xsave. The runners' OS enables XSAVE, so `WINSTUB_FPMODE=fxsave` is ignored (ADR 0056; engine log: `WINSTUB_FPMODE=fxsave ignored: the OS enabled XSAVE`). In CI, "three Windows modes" therefore means native, rewrite, and rewrite with forced %fs rewriting under xsave; the fxsave FP path is covered only by the app check above.

## Known issues (for the release notes and podman-portable docs/limits.md)

- **Livelock under heavy exec load** (also in v0.8.0; fix next).
  - **Trigger:** about 500 or more API execs (`docker exec` / `podman exec` through the API) within 5 minutes.
  - **Mechanism:** Podman's `exit_command_delay` (300 s) keeps about two conmons per exec alive, so the engine carries 1,000 or more stub processes. When the Sentry falls behind, the stubs spin and take every core while runsc does almost nothing. v0.8.0 rerun 50460703153, rewrite: stubs 40.7 CPU-s per 10 s, runsc about 0; 731 execs, then a 558 s exec and the engine wedged.
  - **Why v0.9.0 reaches it sooner:** its execs are faster.
    - The diagnosis worker's 25-minute runs on branch exec-hang-diag (2026-12-19): this build wedged at about 800 execs (median 0.31 s, 3 execs hung over 60 s, attach runs hung) in rewrite-fxsave, and also with catatonit off.
    - v0.8.0 passed those runs (about 2,400 execs, median 0.55 s).
    - At 20 minutes (50460696853) this build passed in all three modes, 1,800 to 2,100 execs.
  - **Cause check:** a 10 s exit delay removes the build-up (50460699973: about 4,500 execs per mode, median 0.18 s, none hung).
  - **Not affected:** healthchecks, compose and `docker run` do not build it up.
  - **For users:** no config-side workaround that keeps Podman's default; avoid tight exec loops.
  - **Not the same bug as platform-rare-hang-under-exec-load:** that was a debug-event buffer on the Go stack, fixed in November.
- **Native mode: unrewritten `%fs` sites** (node platform-fs-unrewritten-sites-silent). ADR 0058 rewrites the sites a lost base would not fault on. Sites the patcher leaves unrewritten (JIT/rwx memory, lazy anonymous text) still run with base 0 in every mode, an unmeasured exposure.
- **ClickHouse server exits with code 246 since ptrace support (ADR 0060)**, because it hashes its patched code (gw:platform-guest-reads-patched-code). The workaround in docs/limits.md, a seccomp profile without ptrace, passes in all three Windows modes.
- **Warm start of a large program is bimodal** (about 7.6 s or 11 to 14 s for ClickHouse; open).
- **The Windows CPU cap overshoots** over short windows (accepted).

## What is new since v0.8.0

gvisor-windows (563a8c9065..e0f430af0d):
- .NET and RabbitMQ run: shared executable memory runs unpatched, and the text of a non-ELF file is lazy (ADR 0059).
- gdb and strace run in all three modes (ADR 0060).
- Native mode rewrites the `%fs` sites a lost base would not fault on (ADR 0058), with its speed recovered (near-veneer relays, one-pass relocation).
- CPU caps charge host CPU time, and cpu.stat of capped cgroups comes from host clocks (ADR 0061, 0064, 0065).
- MemTotal is the host's physical memory (ADR 0062).
- Guest mount paths are slash paths, so /dev is the Sentry's and /dev/fuse exists (ADR 0063).
- The patched-text cache grows when a large program thrashes it, with a digest memo (ADR 0066).
- Patched code is kept on disk across engine starts (ADR 0067).
- A text piece is its whole mapping (ADR 0069): ClickHouse restarts with nothing patched again.
- A traced zombie leader's exit reaches its parent.
- Test fixes: gofer memory-file eviction, the content-identity watch, absolute sleeps.

podman-portable (v0.8.0..acda31ff46):
- Proxy variables, host CAs and a persisted engine config folder (ADR 0022).
- Containers with restart policies start again after an engine restart.
- A session keyring per container (ADR 0023).
- catatonit is the engine's pid 1 and reaps conmon (ADR 0024).
- A healthcheck probe is one podman process.
- The ClickHouse workaround documented.
- New pins of the engine above.

## Correctness (CI)

| repo | gate | run | result |
|---|---|---|---|
| podman-portable (acda31ff46, pin e0f430af0d) | ci, 3 modes + Linux, version v0.9.0-ci (upgrade test ran) | 50420457736 | **red**: acceptance (rewrite-fxsave, exe, run 1) step 10, one exec hung (below); 28 other jobs pass |
| | ci repeat, 3 modes × 5 runs | 50426417048 | 14 of 15 acceptance legs pass; rewrite run 3: compose output cut (below) |
| | ci repeat, rewrite + rewrite-fxsave × 10 | 50439368111 | 20 of 20 pass |
| v0.8.0 (5b9691f), same repeats at the same time | 3 modes × 5; rewrite + rewrite-fxsave × 10 | 50426420646, 50439371488 | 15 of 15 and 20 of 20 Windows legs pass; 3 Linux jobs failed in setup on client download (curl timeout, HTTP 403), before any test |
| | workloads all, 3 modes | 50420466311 | pass, 39 jobs |
| | workloads hard (native, rewrite, rewrite-fxsave, stock) | 50420486577 | pass, 75 jobs |
| | workloads hard, Linux engine (exe of 50420457736) | 50425907046 | pass, 24 jobs |
| | workloads-agent-workspace (claude, opencode, pi, cline, hermes; 3 modes) | 50420470470 | pass, 29 jobs, the same list as v0.8.0's 49267313626 |
| | isolation-probes | 50420462262 | pass: no new gap |
| gvisor-windows (e0f430af0d) | ci, windows-fsscan, podman-acceptance-linux, build (push) | 50414563064, 50414562240, 50414562462, 50414562316 | pass |
| | stress, 60 min, native and rewrite, tripwire on and off | 50420475277 | pass, no hang in 4 legs |

### The red gate: one exec that never returned

**Counts:** Windows acceptance legs across the gate run and both repeats, 38 on this build against 35 on v0.8.0 (same time, same runner pool).

| mode | this build: runs | failures | v0.8.0: runs | failures |
|---|---|---|---|---|
| native | 6 | 0 | 5 | 0 |
| rewrite | 16 | 1 (compose output cut) | 15 | 0 |
| rewrite-fxsave (xsave) | 16 | 1 (exec hang) | 15 | 0 |

**The exec hang** (ci 50420457736, job 155571355246):
- The failing call is step 10 (isolation), `podman exec acc-a readlink /proc/self/ns/mnt`.
- Its output `mnt:[67]` reached the client, but the client never returned: the harness's 900 s timeout ended it.
- Engine log `engine-20261219-005414.err`: exec session 2d4b9d55 started at 00:54:20 (`POST /exec/2d4b9d55…/start 200`). It was never inspected or removed afterwards, and the next request is a `_ping` at 01:09:20.
- The engine stayed healthy; the app check after it ran its execs normally.
- The step's message "acc-b sees  pids" is a consequence: both containers' `sleep 120` had ended, so later execs got "container state improper".
- **Not the livelock:** one exec, no load.
- **Unclassified.** 1 in 38 against 0 in 35 does not separate this build from v0.8.0. The gate stays red; it was not rerun to green.

**The compose output cut** (50426417048, job 155591199674):
- Step 8 `compose up --abort-on-container-exit`: the `cli` container fetched the nginx page and exited 0.
- Compose printed only its first two lines, so the check for "Welcome to nginx" failed.
- Likely a client race, compose's die event arriving before the attach tail. One occurrence.
- execstress's `compose-attach-tail` (15 to 25 runs per job, both builds) never reproduced it.

### Row by row against v0.8.0

Every check of every workload job, by mode, compared with the v0.8.0 gate runs (49267302959, 49267393111, 49270545774), at check level including ungated (info) checks:
- **No check went from pass to fail, and no gated check was dropped.**
- **New KNOWN mark:** `clickhouse-select-1`, ungated, now fails in native, rewrite and rewrite-fxsave (an ungated pass at v0.8.0). This is the exit 246 above.
  - The new workaround checks pass in all three Windows modes: `clickhouse-noptrace-select-1`, `-mergetree`, `-clean-stop`.
  - Linux and stock pass.
- **Harness gap, Linux engine:** `clickhouse-noptrace-select-1` and `-clean-stop` are ungated and fail there with `open /home/ci/share/seccomp-noptrace.json: no such file or directory`. The Linux job does not stage the profile. A test gap, not the engine; node to add in podman-portable's tree after the release.
- **Now gated and passing in all modes:** debuggers (strace, gdb run and breakpoint, plus the new strace -f and gdb step), dotnet aspnet-home and clean-stop, rabbitmq ping, roundtrip and clean-stop, oom guest-meminfo (Windows modes).
- **New gated checks, passing:** `keyring-session-release`, `engine-no-zombies`.
- **Ungated sqlite rows:** sqlite-wal-autocommit-share and sqlite-wal-two-writers went from fail to pass in native; sqlite-wal-autocommit-share went from pass to fail in rewrite-fxsave. These concurrency rows vary between runs.
- **Isolation table:**
  - `fill.store.recover` changed from known fail to ok, with the new `fill.store.rm` failing on both engines; this matches Linux Podman's parity, closed by the owner 2026-12-15.
  - The ungated rule count went from 200 to 217 in the Podman 5.7 column.
  - The listed gaps (symlink owners) are the same as in v0.8.0.

## Speed (CI)

windows-profile 50420475277, gate=release: appspeed and pgstart, median of 3, raw factor against gVisor on Linux (runsc systrap) of the same run, `tools/windows/bench/stage2-check.py`. Result: 0 FAIL. Runner check: CPU loop of native over Linux runsc 1.08x (VOID above 1.5x).

| measure | native | rewrite | rewrite-fxsave (xsave) | limit | v0.8.0 (3zh) |
|---|---|---|---|---|---|
| pgbench -S, % of runsc | 66% | 50% | 50% | >= 50% native, >= 33% rewrite modes | 245 / 175 / 214% |
| TPC-B synchronous_commit=off, % of runsc | 58% | 50% | 51% | same | 194 / 93 / 170% |
| one container fsync / Windows flush | 1.03x | 1.01x | 1.03x | <= 2x | 0.99 / 1.23 / 1.42x |
| one container fdatasync / Windows flush | 0.55x | 0.52x | 0.52x | <= 2x | 0.51 / 0.47 / 0.98x |
| java -version, x runsc | 4.43x | 5.14x | 5.43x | <= 10x | 2.25 / 4.12 / 3.25x |
| javac (Check.java / test program), x runsc | 2.25x / 2.41x | 2.16x / 2.26x | 2.10x / 2.26x | <= 10x | 1.44/1.36, 1.81/1.79, 1.41/1.43x |
| jshell, x runsc | 2.02x | 1.90x | 1.94x | <= 10x | 1.31 / 1.48 / 1.43x |
| test programs (threads / LongStream), x runsc | 3.15x / 3.45x | 3.35x / 2.93x | 3.08x / 3.21x | <= 10x | 1.22/4.77, 1.47/4.84, 1.53/1.97x |
| postgres time-to-ready, steady, x runsc | 2.31x | 2.42x | 2.46x | <= 3x | 1.40 / 1.78 / 1.78x |
| postgres first start after the pull (reported) | 2.99x | 4.34x | 2.94x | not gated | 2.94 / 3.39 / 3.16x |

pgstart (same run): container start to pg_isready 6.07 / 6.42 / 6.56 s against 2.62 s for Linux runsc (2.32x / 2.45x / 2.51x, median of 14).

**The ratios fell because both runners changed, not the engine.**
- Linux runsc moved from EPYC 9V74 to 9V45: pgbench -S 12832 to 26570 tps, TPC-B off 2083 to 3781 tps.
- The Windows runner moved from EPYC 9V45 to Xeon 6973P-C.
- **Control:** the fixed v0.3.0 release binary in the same runs moved about as much as this build.

| | v0.3.0 control | native |
|---|---|---|
| pgbench -S | -38% (31995 to 19763 tps) | -44% (31417 to 17532 tps) |
| TPC-B off | -42% | -46% |
| java -version | +51% | +72% (0.18 to 0.31 s) |

**Same-runner check:** the merge speed gate (ADR 0052) runs this build's engine against v0.8.0's (baseline 563a8c9065) on one runner. On the last merge (piece-ends, windows-profile 50397948040) its appspeed table had 0 FAIL in native and rewrite. rewrite-fxsave is not a merge-gate column; that run's red job is appstart-table, not the speed gate. java -version there: native 0.31 to 0.34 s (1.10x, bound 1.45x), rewrite 0.39 to 0.41 s (1.05x).

**To watch:**
- Native java -version moved more than the control (+72% against +51%).
- The margins are thinner against the faster Linux reference: rewrite modes' pgbench -S at 50% (limit 33%), native TPC-B off at 58% (limit 50%).

## Dev VM

Rewrite-fxsave (CPU without FSGSBASE and XSAVE), on the owner's PC, 2026-12-20: the candidate exe from ci 50420457736, fresh store. The engine log shows `FP state fxsave, 512 bytes, mask 0x0` and the AppContainer sandbox, so this is the fxsave path CI does not reach.

PASS, exit 0, no Defender detection:
- java 252 s and postgres ready 252 s, both including the first pull;
- pgbench init / read-write / read-only 16 / 23 / 24 s;
- postgres after a container restart 20 s; engine restart 17 s, then postgres ready 40 s;
- the port before and after both restarts;
- nginx 57 s, after a restart 7 s;
- healthcheck 49 s, healthcheck burst 122 s.

Engine memory: 338 MB private at the end, 167 to 169 MB after 60 to 180 s idle.

## Open

- The exec-load livelock: the fix is next (owner, 2026-12-20).
- The single-exec hang in acceptance step 10: unclassified, 1 in 38.
- The Linux harness gap for the ClickHouse workaround rows.
- Native `%fs` unrewritten sites, ClickHouse's ptrace exit, and the bimodal warm start, as above.
