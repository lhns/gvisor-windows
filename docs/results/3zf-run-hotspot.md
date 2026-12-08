# 3zf: Where one `podman run --rm alpine true` spends its time

Verdict: the 33 host flushes of each `podman run` are Podman's own: our engine's guest makes the same sync calls on the same files as Podman 6.2.0 natively (its SQLite state database in rollback-journal mode with `_sync=FULL`: 11 transactions, 3 syncs each), and the engine adds none. A flush costs 6.5 ms on a CI runner (0.2 s of a 0.83 s run) and 100 to 590 ms on the dev VM's disk, where it makes a run take seconds; cutting the count was the owner's call: Podman patched to WAL with synchronous=NORMAL (decision 2026-12-08, below). The text cache's full wipe at its 128 MB bound costs 0.08 s per run in rewrite-fxsave on CI (0.83 against 0.75 s with no wipe; inferred 0.6 to 1 s on the dev VM); 256 MB is the smallest bound without a wipe (192 MB still wiped once); the default is 384 MB for headroom (the set counts 262 MB), for about 330 MB more private memory of runsc.exe, as much as any bound that holds the set; podman-portable's oom and soak workloads pass with it. Replacing the wipe by eviction was evaluated and not built (below). The phases of a run: create about 0.18 s, create to init about 0.28 s, the container itself about 0.02 to 0.05 s, teardown about 0.3 s.

Branch `start-hotspot`. Nodes `fs-podman-run-flush-count`, `workloads-podman-run-phases`, `platform-textcache-bound`, `fs-podman-sqlite-durability-decision`, `platform-textcache-bound-decision`. Job `hotspot` of `windows-profile` (`tools/windows/podman/hotspot-run.ps1`, `tools/windows/bench/hotspot-linux.sh`, `tools/windows/bench/hotspot-table.py`).

## Runs

| run | head | what |
|---|---|---|
| [47959014687](https://github.com/lhns/gvisor-windows/actions/runs/47959014687) | `bf5c63a4de` | all sessions; its table's Windows strace columns are empty (see below), tallied by hand from its logs |
| [47963578922](https://github.com/lhns/gvisor-windows/actions/runs/47963578922) | `a90bac3dd5` | the table script splitting the Windows strace logs by time (it reproduces the hand count), the Linux runsc leg on this branch's runsc (all runs exit 0), the cache bound at 128, 192, 256, 384 and 512 MB |

The CI engine is the gvisor-windows harness image (Podman 6.2.0, `cgroups = "disabled"`); podman-portable's engine differs in cgroups and `keyring = false`, which do not sync. The dev VM numbers are from the owner's machine (podman-portable, rewrite-fxsave, 21 runs and a 200-process loop per engine start, `GVISOR_PROFSTATS`); their totals agree at about 33 host flushes per run.

## Flushes by file

Sync syscalls of one `podman run --rm alpine true` after a warm-up run. Ours: runsc `--strace --strace-syscalls=fsync,fdatasync,sync_file_range,syncfs,sync,msync` on the Windows engine, three measured runs, identical in native and rewrite-fxsave. Controls on an ubuntu runner: Podman 6.2.0 (the engine's image) rootful in a privileged runc container with `strace -f -y -p` on the service; the runner's stock rootless Podman 5.7.0 (sqlite) under `strace -f -y`; the same 6.2.0 image in this branch's runsc on Linux (systrap) with `--strace` (run 47963578922).

| file | mount in the engine | ours (Windows), per run | Podman 6.2.0 native | stock 5.7.0 rootless | 6.2.0 in Linux runsc |
|---|---|---|---|---|---|
| `<graph>/db.sql` (fdatasync) | host folder | 11/11/11 | 11 | 11 | 11/11/11 |
| `<graph>/db.sql-journal` (fdatasync) | host folder | 22/22/22 | 22 | 22 | 22/22/22 |
| `<graph>` directory (fdatasync) | host folder | 0 | 0 | 11 | 0 |
| `<run>/networks/ipam.db` (fdatasync) | tmpfs | 4/4/4 | 4 | 0 | 4/4/4 |
| `<run>/overlay-layers/.tmp-mountpoints.json*` (fdatasync) | tmpfs | 7/7/7 | 7 | 7 | 7/7/7 |
| `<run>/overlay-containers/<id>/.tmp-healthcheck.log*` (fdatasync) | tmpfs | 1/1/1 | 1 | 0 | 0 |
| `/var/tmp/.tmp-auth.json.*` (fdatasync) | tmpfs | 0 | 1 | 0 | 1 |
| `<graph>/overlay-containers/<id>/userdata/ctr.log` (fsync) | host folder | 0 | 0 | 0 | 1/1/1 |
| all | | 45 | 46 | 51 | 47 |
| on the host folder | | 33 | | | |

- Every sync our guest makes on the host folder is one Podman makes natively, file for file. Host side, the session counters agree: (733 − 172) data-sync flushes over 20 − 3 runs = 33 per run, and (988 − 223) guest `fdatasync` = 45 per run. Over a whole session the host flushes stay below the guest's calls (733 of 988; on the dev VM 709 to 730 of 984 to 1005, `fsync` 21 to 22 of 23 to 24): the rest go to tmpfs. The Sentry adds no flush.
- The 33 are libpod's state database: `db.sql-journal` is a rollback journal, and Podman 6.2.0 opens it with `_sync=FULL` and no journal mode (`libpod/sqlite_state.go`, compile-time constants, not configurable): 3 syncs per transaction, so 11 transactions per run (which state saves they are is inferred, not traced).
- The pull adds blob-info-cache and image-store syncs (not per run).
- Linux runsc agrees too (11 + 22). In run 47959014687 that leg used the upstream release runsc, where every run failed (`netavark: host netlink socket: IO error: Protocol not available`) and showed 3 + 6; run 47963578922 uses this branch's runsc and checks the exit codes.
- The Windows strace columns of run 47959014687's table are empty because Windows reported stale sizes for the log files runsc holds open, which the script used to frame each run; `hotspot-table.py` now splits the records by time (3 s gaps); in run 47963578922 it gives the counts of the table (11/22/4/7/1 per run, three runs alike), as the hand count of run 47959014687's logs did.

What a flush costs: 6.5 ms on the CI runner (4748 ms for 733), so 0.2 s of a 0.83 s run; on the dev VM 100 to 590 ms each (71 to 430 s for 709 to 730 per engine start), 3 to 19 s per run. A plain 8 KiB flush on that disk was 18 to 165 ms the same night: the disk sets the price, Podman the count.

Options for the owner (none built):
- Keep them. Same durability as Podman on Linux; slow only on a slow disk.
- Podman built with `_journal_mode=WAL` and `_sync=NORMAL` (a patch to libpod's constants in the engine's Podman): consistent after a crash, the last transactions can be lost; about 33 to about 0 syncs per run (WAL syncs at checkpoints). Cost: carrying a Podman patch. Unverified prerequisite: WAL needs a shared mapping of `db.sql-shm` on the host-folder mount, untested in this engine.
- An engine option that skips the host flush for guest syncs on the store (writes still reach Windows' cache, so an engine crash loses nothing; a Windows crash or power cut can). With a rollback journal that can corrupt `db.sql`, after which Podman loses its container list (the images in storage stay). Saves all 33.
- Not proposed: the database on the runroot tmpfs (`static_dir`), which loses Podman's state at every engine restart while storage keeps the containers.

Decision (owner, 2026-12-08): Podman patched to WAL with `_sync=NORMAL`, built from source in podman-portable's engine image (podman-portable branch `sqlite-wal`, its ADR; a runtime-only route would reach WAL but not NORMAL, since the driver sets `synchronous` on every connection from Podman's DSN). Before that, the proof that SQLite's WAL works on the host folder: `tools/windows/bench/wal-check.sh` (kind `wal` of the hotspot job) in an alpine container with a named volume on the store, WAL and a rollback-journal control: four writer processes and a reader (every statement its own process, so `-wal` and `-shm` are mapped, checkpointed and removed again and again), a 2M-row transaction killed with SIGKILL, then a writer running while runsc.exe is killed hard (`taskkill /T /F`), the engine started again and the database checked (integrity, the writer's rows without a gap). The shared mapping of `-shm` is served from the Sentry's page cache (`forcePageCache` on host folders, `winfs_windows.go`), so processes of one sandbox share it. Run 48049079635 (run 48019000181's WAL sessions had broken paths and timed out):

| check | WAL | rollback journal (control) |
|---|---|---|
| 4 writers + 1 reader, 400 one-row transactions in separate processes | 0 failures, 400 of 400 rows | 0 failures, 400 of 400 |
| integrity | ok | ok |
| writer running while runsc.exe is killed hard, then the engine started again | `t.db t.db-shm t.db-wal` left, integrity ok, 514 rows numbered 1 to 514 (no gap), 400 of 400 earlier rows, a new write ok, still WAL | `t.db t.db-journal` left, integrity ok, 617 of 617, 400 of 400, write ok |

In that run the SIGKILL of a writer missed (the 2M-row transaction had committed). Run 48068050075 kills a 50M-row transaction 1 s in, while it runs: 0 of its rows, integrity ok, in WAL and in the control; the rest as above (hard engine kill: 580 and 419 rows, no gap, integrity ok).

Result in podman-portable (branch `sqlite-wal`, ADR 0018; workloads run 48074286824, job `walflush`, v0.7.0 against the patched Podman on one runner): data-sync flushes per `podman run` 33 to 0, wall time per run 974 to 680 ms. Killing the engine after 371 successful create/run commands lost none of them.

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
- 512 MB already holds everything patched since the engine start (no reset, the same counts as 2048 MB). It costs about 330 MB more private memory of runsc.exe (400 to about 730 MB); section-backed text may add more than the private bytes show (run 47963578922 adds the system's committed bytes).
- The wipe settles by itself when a run's own set fits: natively 128 MB wipes twice in the whole session, then relocates as much as with no bound (2804 against 2852). In rewrite-fxsave it never settles (23 wipes in about 22 runs) and only just misses: about 49 large entries fill 128 MB (1170 first-time patches over 24 fills) against about 54 first-time patches per run. After a wipe only one run's set is stored again, so a bound a little over 128 MB may stop the wipes at a fraction of the 330 MB; the arms of run 47963578922 (192, 256, 384 MB) answer that.
- On the dev VM a first-time large patch costs about 20 ms (33.5 s for 1637) and a relocation 3.6 to 6.5 ms, with 870 to 1640 first-time patches per engine start: inferred, not measured, the bound costs about 0.6 to 1 s of summed patch time per run there.
- The intermediate bounds (run 47963578922, another runner, same order of arms):

  | arm | run median | resets | large texts first time | runsc private |
  |---|---|---|---|---|
  | 128 MB (a, b) | 1.04, 1.04 s | 23, 23 | 1170, 1182 | 403, 407 MB |
  | 192 MB | 0.94 s | 1 | 124 | 604 MB |
  | 256 MB (a, b) | 0.99, 0.93 s | 0, 0 | 94, 94 | 760, 730 MB |
  | 384 MB | 0.93 s | 0 | 94 | 724 MB |
  | 512 MB | 0.89 s | 0 | 94 | 687 MB |

  The 4 to 8 s runs of the two 256 MB arms are the disk: their sessions' data-sync flushes took 12.5 and 24.9 s against 4.2 to 4.7 s in every other arm. The system's committed bytes (250 to 996 MB for the same arm) were too noisy to use.
- Decision (owner, 2026-12-08): the smallest bound without a wipe, 256 MB; then 384 MB for headroom (coordinator, 2026-12-08), since the set counts 262 MB and a larger bound costs no more for it. Memory check, podman-portable workloads oom and soak with runsc of this branch at 256 MB (run 48049178960): all pass; oom's file-cache rows pass (host commit back within 270 MB at 60 s after 2 GB through a volume, Sentry file cache bound held); soak 90 min: runsc.exe private 495 to 705 MB in rewrite-fxsave (max working set 715 MB), 454 to 348 MB natively. At 384 MB (run 48068040083) all pass again; rewrite-fxsave uses more than at 256 MB, so these workloads keep more than `podman run` does: oom peak private 788 MB (698 at 256), soak private 595 to 784 MB (495 to 705), max working set 828 MB (715); natively soak private 406 to 413 MB. The default in `textcache_windows.go` is 384 MB. Its cost is about 330 MB of private memory, the same as any bound that holds the set: the bound limits what is kept, and the set is what one engine session patches. Run 48019000181's cache sessions (256 against 128 MB) are in the entry-size paragraph below; its WAL sessions timed out on a script bug. The merge speed gate on the final branch passed (48138586628, 0 FAIL; an earlier run's 1.19x pgbench -S rows did not repeat).

Eviction instead of the wipe, evaluated, not built:
- An entry is keyed by the history of the address space before it, and a re-patch mixes in a fresh serial, so evicting an entry orphans every entry after it in its chain: oldest-first and least-recently-used both pick the roots first. Only evicting whole subtrees (an entry and everything under its history) keeps the rest usable.
- The workload reuses its whole set every run (about 136 large texts relocated per run at 512 MB and up). If one run's set fits the bound, the wipe already settles (natively above); if it does not, no eviction policy holds it, as each run cycles through the whole set. Eviction only changes the case in between, which a slightly larger bound covers more simply. The wipe already reaches about 60% hits on large texts (1793 of 2963).
- The prize is 0.08 s per run on CI, inferred 0.6 to 1 s on the dev VM; the cost is correctness-critical bookkeeping in the patch cache (subtree links, entries in use). Not built: a bound that fits one run's set gets the same for one constant. Shrinking each entry would make any bound hold more. The premise of results 3g (a whole state of about 2.8 MB, mostly a copy of the stub area) no longer holds: entries are deltas now (ADR 0034, `textdelta_windows.go`), which keep only the stub-area ranges the patch wrote, the patched text's sections and the original text bytes for the exact comparison. Counters of the three (`winstub text cache stored (MB): ...`, run 48019000181, whose hotspot job then timed out in its broken WAL sessions; the cache sessions finished): at 256 MB in rewrite-fxsave a session stores 140 entries counted as 262 MB: 111 MB original text, 111 MB patched text sections, 7.7 MB stub area and about 32 MB of map and list records (2 MB natively). Not shrunk: the stub area is already small, the sections are the patched code itself, and dropping the original text for a hash would hash about 110 MB of text per run on the hits (tens of ms of CPU per run, estimated) to save 111 MB. Margin: the set counts 262 MB against the 256 MB bound (the check runs before an entry is added), so a workload that patches a little more than `podman run` wipes again; this runner showed no wall difference between 128 and 256 MB (medians 0.66 to 0.72 s either way; patching 4.3 s against 1.4 s summed per session), the earlier ones 0.08 to 0.1 s per run.
