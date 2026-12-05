# 3za: Steady postgres start regression: the unix forward serialised its two directions

Verdict: the regression is real, and postgres is not the cause. Since the unix-forward fix of results 3u (merge ffe1fac4b), every `podman run` through the forwarded AF_UNIX socket took about 1.7 s longer on the host, in every mode. The guest's own time did not change. `winnat.ListenUnix` created its sockets without `WSA_FLAG_OVERLAPPED`. Windows runs only one call at a time on such a socket, so the relay's write of each answer waited behind the other direction's pending read until that read's 200 ms `WSAPoll` round ended. With `WSA_FLAG_OVERLAPPED` (calls still block), the time is back at v0.6.0's level.

Branch `pgstart-regress`. Node `runsc-unix-forward-serialised`.

## Real, and where

The appspeed row "postgres time-to-ready, steady" (`pgsteady_wall`) is the host's wall time of a whole `podman run`. `pgsteady_in` is the guest's own initdb plus start. Across runs, only the host part grew, and the other apps grew by the same amount. For example, rewrite mode in v0.6.0 run 47012754600 against head run 47366306804:

| | v0.6.0 (4fc00e2f4) | head (ffe1fac4b) |
|---|---|---|
| pgsteady_wall (s) | 7.24 7.28 7.70 | 9.94 8.68 8.88 |
| pgsteady_in (s) | 5.38 4.89 5.31 | 6.31 5.20 5.05 |
| python_wall (s) | 2.53 2.26 2.20 | 4.84 4.05 4.01 |
| cpu_wall − cpu_loop (s) | about 1.3 | about 3.0 |

Native grew too: `python_wall` was 1.2–2.0 s before, 2.7–3.5 s after (runs 47158380306, 47211892587, 47295524071, 47337308687). Native's steady postgres moved less only because its guest time fell at the same moment (ADR 0043 and the `%fs` pre-repair, `pgsteady_in` from 4.6–5.9 to 3.9–4.9 s). Run 47158380306 (6daea92d54, after those changes) was still fast. The regression therefore lies in 6daea92d54..ffe1fac4b: the space reserve (e8be8b0179) and the stdin-hang merge.

Same runner, rewrite mode, interleaved, runsc built from each commit (windows-profile run 47388294381, `label@SHA` columns, apps python/redis/cpu/pgsteady). Each cell lists the three rounds of each repetition; medians are over 9 values for v060 and pre, and over 6 for head. Head's third repetition never ran: the job hit its 360-minute limit during the stuck blockc leg. Linux runsc, same run: pgsteady_wall 3.16 3.28 3.24 s, python_wall 0.81 0.81 0.80 s.

| column | pgsteady_wall (s) | pgsteady_in (s) | python_wall (s) | redis_wall (s) | cpu_loop (s) |
|---|---|---|---|---|---|
| v060 = 4fc00e2f4 | 7.74 6.83 6.79 / 7.94 6.88 6.74 / 7.77 6.96 6.84 (median 6.88) | 4.72 | 2.22 | 2.71 | 12.02 |
| pre = 9ac7666e57 (space reserve in, unix forward not) | 7.66 6.77 6.74 / 7.99 7.22 6.63 / 8.04 6.55 6.86 (median 6.86) | 4.78 | 2.17 | 2.63 | 11.90 |
| head = ffe1fac4b | 8.61 8.85 8.68 / 9.69 8.09 8.32 (median 8.64) | 5.12 | 4.08 | 4.49 | 12.00 |

v0.6.0 and pre are the same, and head is 1.8 s slower per run. The only code change from pre to head is `runsc/winrunsc` switching from `net.Listen("unix")` to `winnat.ListenUnix`. A fourth column, 712e7dae5d (blocking reads without the poll), never got an answer from the engine. Blocka and blockb each timed out after 9000 s, and blockc was cut off by the job limit. Most likely the same serialisation caused this: the answer's write waited forever behind a blocking read.

The cost followed the poll interval (windows-profile run 47449434143, rewrite, interleaved, a diagnostic `WINNAT_UNIX_POLL_MS` override since removed; Linux runsc reference for pgsteady_wall 2.44 2.54 2.59 s):

| column | pgsteady_wall median (s) | python_wall median (s) | redis_wall median (s) |
|---|---|---|---|
| v060 | 6.16 | 2.45 | 2.30 |
| poll 200 ms (head) | 8.22 | 3.98 | 4.44 |
| poll 20 ms | 6.68 | 2.28 | 2.38 |
| poll 5 ms | 6.53 | 2.21 | 2.23 |

(The last leg, p5c, did not run: the runner's disk was full after 11 legs, each with its own image store. Keep A/B runs with `APPSPEED_APPS` to about 10 legs.)

## Mechanism

Unit tests in `pkg/tcpip/winnat/unixhost_windows_test.go` (windows-net) showed that a waiting read wakes at once, for data (`TestUnixWaitingReadLatency`) and for EOF (`TestUnixWaitingReadEOFLatency`). The relay instead has two goroutines on one connection: one waits for the client's next bytes while the other writes the answer. `TestUnixWriteWhileReadWaits` writes while a read waits on the same connection:
- red (run 47457771594, ffe1fac4b's code): mean 188 ms, worst 194 ms per write;
- green with `WSA_FLAG_OVERLAPPED` on the listening socket, which the accepted sockets inherit (run 47458080642): mean 11 µs, worst 0.4 ms.

The 3u tests, including `TestUnixHalfCloseEOF` (2000 half-closes), stay green.

## Fix

`winnat.ListenUnix` creates the listening socket with `WSA_FLAG_OVERLAPPED|WSA_FLAG_NO_HANDLE_INHERIT`. Calls without an OVERLAPPED structure still block, so the read path validated in 3u (poll, then receive) is unchanged.

Also on this branch: `windows-profile` appspeed takes `label@SHA` columns (runsc.exe built from that commit on the same runner) and `APPSPEED_APPS=a/b` (only those app scripts).

## Gates

windows-profile run 47458623913 (appspeed with its default columns, plus pgstart) passes stage2-check with 0 FAIL. Steady postgres start, per round. Linux runsc in the same run: pgsteady_wall 2.72 2.96 2.82 s, python_wall 1.01 0.71 0.85 s.

| column | pgsteady_wall (s) | pgsteady_in (s) | python_wall (s) | ratio, raw (CPU-loop ratio) |
|---|---|---|---|---|
| native | 4.79 5.15 5.24 | 3.72 3.61 3.81 | 1.54 1.26 1.24 | 1.83x (1.08x) |
| rewrite | 6.22 6.02 5.84 | 4.89 4.13 4.04 | 2.12 1.88 1.78 | 2.13x (1.21x) |
| rewrite-fxsave | 6.25 6.27 6.28 | 4.84 4.37 4.38 | 1.94 1.86 1.69 | 2.22x (1.22x) |
| v030 (release v0.3.0) | 5.46 5.51 5.22 | 4.30 3.89 3.74 | 2.01 1.51 1.54 | |

For comparison, v0.6.0 (run 47012754600) had 2.55x, 2.68x and 2.68x.

The other gates are green on the fix:
- windows-sentry-guests 47458631976;
- windows-runsc 47458636064;
- windows-fs 47458640622;
- podman-windows, 3 modes: 47458644975;
- podman-stdin-loop 47458648943, the 3u repro: ok=200, hang=0, fail=0 in each of the 9 mode-and-arm jobs (podman-unix, podman-unix-tcp and docker-pipe; native, rewrite and rewrite-fxsave);
- windows-net 47458080642.

windows-platform 47458628035 first failed in `TestMemoryRelease` (winstub), which this change does not touch. That test reads the system-wide commit charge (`GetPerformanceInfo`), and it grew by 769 MB where the test wants 900 MB for its 1 GB allocation. Its rerun (attempt 2 of the same run) passed.
