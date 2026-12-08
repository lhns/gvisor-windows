# 3zf: Where one `podman run --rm alpine true` spends its time

Verdict: the 33 host flushes of each `podman run` are Podman's own: our engine's guest makes the same sync calls on the same files as Podman 6.2.0 natively (its SQLite state database in rollback-journal mode with `_sync=FULL`: 11 transactions, 3 syncs each), and the engine adds none. A flush costs 6.5 ms on a CI runner (0.2 s of a 0.83 s run) and 100 to 590 ms on the dev VM's disk, where it makes a run take seconds; cutting the count is a durability decision for the owner. The text cache's full wipe at its 128 MB bound costs 0.08 s per run in rewrite-fxsave (0.83 against 0.75 s with no wipe) for about 330 MB more engine memory; replacing the wipe by eviction was evaluated and not built (below). The phases of a run: create about 0.18 s, the container itself about 0.05 s, teardown about 0.3 s.

Branch `start-hotspot`. Nodes `fs-podman-run-flush-count`, `workloads-podman-run-phases`, `platform-textcache-bound`, `fs-podman-sqlite-durability-decision`, `platform-textcache-bound-decision`. Job `hotspot` of `windows-profile` (`tools/windows/podman/hotspot-run.ps1`, `tools/windows/bench/hotspot-linux.sh`, `tools/windows/bench/hotspot-table.py`).

## Runs

| run | head | what |
|---|---|---|
| [47959014687](https://github.com/lhns/gvisor-windows/actions/runs/47959014687) | `bf5c63a4de` | all sessions; its table's Windows strace columns are empty (see below), tallied by hand from its logs |
| [47962362872](https://github.com/lhns/gvisor-windows/actions/runs/47962362872) | `30989bf99a` | the table script splitting the Windows strace logs by time (strace and phase sessions only; pending when this was written) |

The dev VM numbers are from the owner's machine (podman-portable, rewrite-fxsave, 21 runs and a 200-process loop per engine start, `GVISOR_PROFSTATS`).

## Flushes by file

Sync syscalls of one `podman run --rm alpine true` after a warm-up run. Ours: runsc `--strace --strace-syscalls=fsync,fdatasync,sync_file_range,syncfs,sync,msync` on the Windows engine, three measured runs, identical in native and rewrite-fxsave. Controls on an ubuntu runner: Podman 6.2.0 (the engine's image) rootful in a privileged runc container with `strace -f -y -p` on the service; the runner's stock rootless Podman 5.7.0 (sqlite) under `strace -f -y`; the same 6.2.0 image in upstream runsc (systrap) with `--strace`.

| file | mount in the engine | ours (Windows), per run | Podman 6.2.0 native | stock 5.7.0 rootless | 6.2.0 in Linux runsc |
|---|---|---|---|---|---|
| `<graph>/db.sql` (fdatasync) | host folder | 11/11/11 | 11 | 11 | 3/3/3 |
| `<graph>/db.sql-journal` (fdatasync) | host folder | 22/22/22 | 22 | 22 | 6/6/6 |
| `<graph>` directory (fdatasync) | host folder | 0 | 0 | 11 | 0 |
| `<run>/networks/ipam.db` (fdatasync) | tmpfs | 4/4/4 | 4 | 0 | 4/4/4 |
| `<run>/overlay-layers/.tmp-mountpoints.json*` (fdatasync) | tmpfs | 7/7/7 | 7 | 7 | 7/7/7 |
| `<run>/overlay-containers/<id>/.tmp-healthcheck.log*` (fdatasync) | tmpfs | 1/1/1 | 1 | 0 | 0 |
| `/var/tmp/.tmp-auth.json.*` (fdatasync) | tmpfs | 0 | 1 | 0 | 1 |
| all | | 45 | 46 | 51 | 21 |
| on the host folder | | 33 | | | |

- Every sync our guest makes on the host folder is one Podman makes natively, file for file. Host side, the session counters agree: (733 − 172) data-sync flushes over 20 − 3 runs = 33 per run, and (988 − 223) guest `fdatasync` = 45 per run. Over a whole session the host flushes stay below the guest's calls (733 of 988; on the dev VM 709 to 730 of 984 to 1005, `fsync` 21 to 22 of 23 to 24): the rest go to tmpfs. The Sentry adds no flush.
- The 33 are libpod's state database: `db.sql-journal` is a rollback journal, and Podman 6.2.0 opens it with `_sync=FULL` and no journal mode (`libpod/sqlite_state.go`, compile-time constants, not configurable): 3 syncs per transaction, 11 transactions per run (create, init, start, died, cleanup, remove and their state saves).
- The pull adds blob-info-cache and image-store syncs (not per run).
- Unexplained, and not ours: in Linux runsc the same image makes 3 + 6 database syncs per run instead of 11 + 22. Our Windows engine matches native Podman, so this does not change the verdict.
- The Windows strace columns of run 47959014687's table are empty because Windows reported stale sizes for the log files runsc holds open, which the script used to frame each run; `hotspot-table.py` now splits the records by time (3 s gaps); run 47962362872 checks it (pending when this was written; the per-run counts above are that split done by hand on run 47959014687's logs).

What a flush costs: 6.5 ms on the CI runner (4748 ms for 733), so 0.2 s of a 0.83 s run; on the dev VM 100 to 590 ms each (71 to 430 s for 709 to 730 per engine start), 3 to 19 s per run. A plain 8 KiB flush on that disk was 18 to 165 ms the same night: the disk sets the price, Podman the count.

Options for the owner (none built):
- Keep them. Same durability as Podman on Linux; slow only on a slow disk.
- Podman built with `_journal_mode=WAL` and `_sync=NORMAL` (a patch to libpod's constants in the engine's Podman): consistent after a crash, the last transactions can be lost; about 33 to about 0 syncs per run (WAL syncs at checkpoints). Cost: carrying a Podman patch.
- An engine option that skips the host flush for guest syncs on the store (writes still reach Windows' cache, so an engine crash loses nothing; a Windows crash or power cut can). With a rollback journal that can corrupt `db.sql`, after which Podman loses its container list (the images in storage stay). Saves all 33.
- Not proposed: the database on the runroot tmpfs (`static_dir`), which loses Podman's state at every engine restart while storage keeps the containers.

## Phases of a run

Session `phase` (10 runs and 10 each of `create`, `start -a`, `rm` as separate commands, medians), and the engine's events of the `--log-level=debug` run (nanosecond times; the debug log itself has whole seconds):

| | rewrite-fxsave | native |
|---|---|---|
| `podman run --rm` | 0.83 s | 0.64 s |
| `create` | 0.18 s | 0.18 s |
| `start -a` | 0.50 s | 0.39 s |
| `rm` | 0.35 s | 0.28 s |
| events: create to init | 277 ms | 151 ms |
| init to start | 32 ms | 21 ms |
| start to died (the container) | 22 ms | 48 ms |
| died to remove | 317 ms | 232 ms |
| create to remove / client wall | 648 / 805 ms | 452 / 601 ms |

The container runs for about 20 to 50 ms; the rest is Podman's bookkeeping around it (network, mounts, conmon, crun, the 11 state transactions), which the modes slow by their exec and patch costs.

## Text cache bound

The cache of patched text (`WINSTUB_TEXTCACHE_MB`, default 128, `textcache_windows.go`) lives in the engine's memory only: nothing is kept across engine starts. Past the bound it drops every entry; since entries chain through the history of their address space, everything after a dropped entry misses too.

Sessions `cache`, one runner, in this order: engine start, pull, a warm-up and 20 runs, PROFSTATS of the whole session:

| arm | run median | resets | large texts: first time / relocated / cached | text time, summed | runsc peak working set / private |
|---|---|---|---|---|---|
| rewrite-fxsave, 128 MB (a) | 0.83 s | 23 | 1170 / 1536 / 257 | 6.9 s | 552 / 400 MB |
| rewrite-fxsave, 2048 MB (a) | 0.75 s | 0 | 94 / 2852 / 17 | 4.9 s | 873 / 735 MB |
| rewrite-fxsave, 512 MB | 0.76 s | 0 | 94 / 2852 / 17 | 5.0 s | 888 / 723 MB |
| rewrite-fxsave, 2048 MB (b) | 0.74 s | 0 | 94 / 2852 / 17 | 5.0 s | 906 / 762 MB |
| rewrite-fxsave, 128 MB (b) | 0.84 s | 23 | 1170 / 1536 / 257 | 7.2 s | 541 / 392 MB |
| native, 128 MB | 0.62 s | 2 | 142 / 2804 / 17 | 2.5 s | 604 / 465 MB |
| native, 2048 MB | 0.63 s | 0 | 94 / 2852 / 17 | 2.4 s | 693 / 557 MB |

- In rewrite-fxsave the wipe costs 0.08 s per run (about 10%): a first-time patch of a large text is 4.6 ms here and a relocation 0.8 to 1.0 ms. Results 3g (postgres) found the two equal (2.2 ms); in this workload they are not. Natively there is nothing to gain.
- 512 MB already holds the whole working set (no reset, the same counts as 2048 MB). It costs about 330 MB more private memory of runsc.exe (400 to about 730 MB); section-backed text may add more than the private bytes show (not measured).
- On the dev VM a first-time large patch costs about 20 ms (33.5 s for 1637) and a relocation 3.6 to 6.5 ms, with 870 to 1640 first-time patches per engine start: inferred, not measured, the bound costs about 0.6 to 1 s of summed patch time per run there.
- Not changed: +330 MB for 10% in one mode is the owner's call (`platform-textcache-bound-decision`). A user can set `WINSTUB_TEXTCACHE_MB=512` today.

Eviction instead of the wipe, evaluated, not built:
- An entry is keyed by the history of the address space before it, and a re-patch mixes in a fresh serial, so evicting an entry orphans every entry after it in its chain: oldest-first and least-recently-used both pick the roots first. Only evicting whole subtrees (an entry and everything under its history) keeps the rest usable.
- The workload reuses its whole set every run (about 136 large texts relocated per run at 512 MB and up), so at 128 MB a bound holds about a third of it; the wipe already reaches about 60% hits on large texts (1793 of 2963). Under cyclic reuse of a set bigger than the bound, eviction by recency gains little over a wipe, and the whole prize is 0.08 s per run.
- The cost: correctness-critical bookkeeping in the patch cache (subtree links, entries in use). Not worth building for a ceiling of 0.08 s; shrinking each entry (results 3g: a rewrite-fxsave state is about 2.8 MB, mostly a copy of the stub area) would let 128 MB hold the set and is the lever, a new node if wanted.
