# 3zh: v0.8.0 release verdict

Verdict: every CI gate is green in the three Windows modes and on Linux except one isolation row listed as known, the speed check has 0 FAIL and the 60-minute stress run has no hang; v0.8.0 ships with two known issues: native-mode %fs silent corruption, and removal failing at 0 free on Linux (reserve off).

Builds: podman-portable 5b9691f, the same engine and launcher sources as the gated 1945c67 (gvisor-windows 563a8c9065). The dev VM app check passes on the final exe up to the step where the PC's memory guard stopped it (full pass on the earlier candidate ae879da); its timing is open. The known issues: silent memory corruption after a lost `%fs` base in native mode, and a container that cannot be removed when the Linux engine's store fills to exactly 0 free with the disk reserve off.

## Known issues (in the release notes and podman-portable docs/limits.md)

- **Native mode can corrupt data silently** (also in v0.7.0; node platform-native-fs-base-lost-silent). In native mode, the default on CPUs with FSGSBASE, Windows can drop a stub thread's `%fs` base when another thread of the container has a debug event. A guest `%fs` access then goes to its bare operand address. The engine repairs this when the access faults (563a8c906 repairs it wherever the decoded operand proves it), but if that address is mapped the access reads or writes the wrong memory without an error. How often is not measured. The rewrite modes are not affected: `WINSTUB_FSMODE=rewrite` avoids it at some speed cost.
  - Correction (2026-12-14): Windows drops the base on ordinary context switches, not only at another thread's debug event: 25 to 60 times per second per busy thread (TestFSBaseLostSilent, windows-platform 49333299838 and 49336548500), always to 0. An access whose bare address (offset from 0) is mapped then reads or writes the wrong memory without an error; how often real programs hit such a site is not measured. `WINSTUB_FSMODE=rewrite` avoids this lost-base path, the frequent one, but in both modes %fs instructions the patcher leaves unrewritten (JIT or other writable-executable memory, lazy anonymous text, data-like gaps, encodings it cannot decode) run with base 0, a smaller exposure, also not measured. Nodes platform-native-fs-base-lost-silent and platform-fs-unrewritten-sites-silent.
- **Linux engine, `--disk-reserve 0`: a store filled to exactly 0 free blocks the container's removal** (podman-portable node engine-linux-full-store-zero-free). Removing the filling container fails (c/storage's temp dir: no space left on device; Podman's database: database or disk is full), so the space does not come back. The default reserve (256 MiB, ADR 0044) avoids it and passes in every run. Isolation-probes row `fill.store.recover` (reserve off) failed in the release gate 49267295587 and is now listed as known in `ci/isolation-probes/table.py`. Not a regression: the outcome tracks the volume's free space before the fill to the 4 KiB block (ok at 3704074240 and 3704070144 bytes, fail at 3704066048 and 3704061952, 12 runs), and the engine payload sits on the same volume, so the build's size moves it. A bisect first pointed at store-wedge's overlay hard-link rename, but a diagnostic build (49308584840) showed that code never runs in this flow, and the build from before store-wedge (e5cd328938) fails too with 16 KiB less free space (control 49314356835: free before the fill 3704057856, both rounds fail with 0 free after the removal).

## What is new since v0.7.0

gvisor-windows:
- Stub processes run as AppContainers by default (ADR 0050, 0054): a stub that gets native code running cannot open sockets, reach host loopback services or read the registry. `WINSTUB_SANDBOX=lockdown` selects the previous token.
- UPX-packed binaries run: lazy file text is patched by the flow of the code (ADR 0051), and the `%fs` sites of lazy anonymous text are handled (ADR 0053; results 3zd, 3zg).
- The FP state format follows XCR0 (ADR 0056): forced fxsave on an AVX host no longer loses ymm, zmm and opmask state.
- Host access times for the image store (ADR 0055).
- The gateway API (`10.0.2.2:80`) answers only the sandbox's own sockets (ADR 0057), so containers can no longer expose or unexpose host ports.
- A 384 MB text cache.
- The merge speed gate against the last release on the same runner (ADR 0052, results 3ze).
- store-wedge: dpkg replacing a library that is mapped (apt upgrade inside `podman build` and `run`), and the rename between hard links of one file that wedged the store.
- The lost `%fs` base repaired wherever the decoded operand proves it, review cleanups, and an upstream gVisor merge (259 commits).
- Merged right after v0.7.0 and first released here: platform-leftovers (ADR 0046, 0047), directory fsync (results 3v), dr-fs (ADR 0049, results 3y), the UPX copy-restore fix.

podman-portable:
- Podman's database in WAL mode (ADR 0018), the store re-check (ADR 0019), stale temp dirs that never fail the store (ADR 0020), device nodes skipped where the Linux engine's store refuses them (ADR 0021; the OpenSearch pull).
- Harder apps as workloads (docs/workloads-hard-apps.md), a sweep of untested Podman features (docs/feature-sweep.md), docs/limits.md, and a cleanup of the repo.

Not in this release (merge after it): restart of `--restart=always` containers at engine start, and proxy configuration.

## Correctness (CI)

| repo | gate | run | result |
|---|---|---|---|
| podman-portable (1945c67, pin 563a8c9065) | ci, 3 modes + Linux (version v0.8.0-ci, so the upgrade refusal test ran too) | 49267285019 | pass |
| | workloads, all, 3 modes | 49267302959 | pass, 47 of 47 jobs |
| | workloads hard (native, rewrite, rewrite-fxsave, linux, stock) | 49267393111, Linux legs 49270545774 | pass; the 17 Linux legs of the first run started before ci had uploaded the Linux launcher (no file to test) and pass in the second run; no stock or Windows failure |
| | workloads-agent-workspace (claude, opencode, pi, cline, hermes; 3 modes) | 49267313626 | pass |
| | isolation-probes | 49267295587 | one gap, `fill.store.recover` reserve off on the Linux engine (known issue above); everything else as accepted |
| | isolation-probes, disk-fill jobs only, 3 rounds | 49274524806 | the same row fails in all 3 rounds (free 0 after the removal); the reserve-on rows pass |
| (5b9691f: the known row, limits.md; CI and docs only) | isolation-probes (exe of 49267285019) | 49321589380 | pass: no gap, `fill.store.recover` (linux-engine, reserve off) shown as known |
| gvisor-windows (563a8c906) | ci, windows-fsscan | 49263000371, 49262999993 | pass |
| (small-cleanups head 945c7bedf) | ci, windows-platform count=500 native, windows-fsscan | 49186364153, 49186367801, 49186371839 | pass |
| | stress, 60 min, native and rewrite, tripwire on and off | 49267319589 | pass, no hang in 4 legs |

5b9691f differs from 1945c67 only in `ci/isolation-probes/table.py`, `docs/limits.md` and the roadmap, so the engine and exe gates of 1945c67 carry over; release.yml builds the release from 5b9691f, the same engine and launcher sources.

## Speed (CI)

windows-profile run 49267319589, gate=release: appspeed and pgstart, median of 3, raw factor against gVisor on Linux (runsc systrap) of the same run, `tools/windows/bench/stage2-check.py`: 0 FAIL. Runner check: CPU loop of native over Linux runsc 0.72x (VOID above 1.5x).

| measure | native | rewrite | rewrite-fxsave | limit |
|---|---|---|---|---|
| pgbench -S, % of runsc | 245% | 175% | 214% | >= 50% native, >= 33% rewrite modes |
| TPC-B synchronous_commit=off, % of runsc | 194% | 93% | 170% | same |
| one container fsync / Windows flush | 0.99x | 1.23x | 1.42x | <= 2x |
| one container fdatasync / Windows flush | 0.51x | 0.47x | 0.98x | <= 2x |
| java -version, x runsc | 2.25x | 4.12x | 3.25x | <= 10x |
| javac (Check.java / test program), x runsc | 1.44x / 1.36x | 1.81x / 1.79x | 1.41x / 1.43x | <= 10x |
| jshell, x runsc | 1.31x | 1.48x | 1.43x | <= 10x |
| test programs (threads / LongStream), x runsc | 1.22x / 4.77x | 1.47x / 4.84x | 1.53x / 1.97x | <= 10x |
| postgres time-to-ready, steady, x runsc | 1.40x | 1.78x | 1.78x | <= 3x |
| postgres time-to-ready, first start after the pull (reported) | 2.94x | 3.39x | 3.16x | not gated |

v0.7.0 (3zb): steady postgres start 1.83x / 2.13x / 2.22x. Not gated, one outlier: the rewrite leg's TPC-B with synchronous commit was 51 tps (5% of runsc, 581 and 587 in the other modes) and its `dd oflag=dsync` 4.03x a Windows flush, with that leg's plain Windows flush slower too (6.5 ms against 4.4 ms). pgstart in the same run: container start to pg_isready 6.12 s / 7.12 s / 7.27 s against 2.42 s for Linux runsc (2.53x / 2.94x / 3.00x).

## Dev VM

Rewrite-fxsave (CPU without FSGSBASE and XSAVE), on this PC.

Final exe `podman-portable-v0.8.0-ci-windows-amd64.exe` from ci 49267285019, fresh store `C:\Users\pierr\pp-rc\home080`, 2026-12-14. The engine log shows `winstub: FP state fxsave, 512 bytes, mask 0x0` (12:04:10) and `winstub: sandbox appcontainer: first stub created … job assigned at creation` (12:04:12).
- Pass, no FAIL: java, postgres start, pgbench -i / read-write / read-only, the port before and after a container restart, postgres after a container restart, engine restart and the port after it, nginx and nginx after a restart, healthcheck, healthcheck-burst up to "settled" (58 s).
- Not run: the restart phase of healthcheck-burst and the idle memory readings. The host's memory guard (the PC was low on memory) ended the check at 12:19:56, 7 s after the last log line, mid-step; on ae879da that phase took 147 s. Not a hang.

Full pass, every step and APP PASS: candidate ae879da (gvisor-windows 4412af0b7e), 2026-12-09, `C:\Users\pierr\pp-rc\appcheck2.log`; its engine log `C:\Users\pierr\pp-rc\home\podman-portable\instances\default\logs\engine-*.err` shows FP state fxsave (15:13:57) and the AppContainer sandbox (15:14:09). Between ae879da and the final build, Windows code that rewrite-fxsave runs changed: forwarder auth (winnat), store-wedge (gofer and overlay), the patching cleanups and the `%fs` repair of 563a8c906, and podman-portable's stale temp dir patch. The partial pass above is on the final exe itself, so it covers that change except the burst's restart phase, which CI covers in all three modes.

Timing is open: the PC was memory-starved in both runs (first pulls took 3 to 6 times longer than on 2026-12-05). A full rerun on an idle PC is a follow-up.

## Open

- The two known issues above: the native `%fs` fix (node platform-native-fs-base-lost-silent) and removal at 0 free with the reserve off (node engine-linux-full-store-zero-free).
- Dev VM timing and the full app check on an idle PC.
