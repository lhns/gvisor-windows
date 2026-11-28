# 2t: slow first pull on the development VM

Branch `slow-cold-pull`. Track 0 of the round after the owner's v0.4.0 test on the development VM (QEMU, no FSGSBASE/XSAVE/AVX, rewrite-fxsave chosen from CPUID, 16 vCPUs, VirtIO SCSI disk, Defender real-time protection on, data folder not excluded).

Verdict: the cold pull was slow because the engine's store (`/var/lib/containers`, a host-folder bind mount) revalidated every path component on every use, a host open plus a metadata-stream read of about 1 to 3 ms each on this VM; with the store mounted `cache=watched` and no-op chmod/chown no longer writing a metadata stream, on a fresh store on the VM a cold pull took 71 s instead of 370 s (quiet VM) and a cold `docker run -ti --rm debian true` 151 s instead of 1159 s (same load, VM busier), and in CI the acceptance pull and apt build got 2x and 9x faster.

## What the owner saw, explained

- One cold pull alone takes 6 min here (370 s, run 1 below): the 6 minutes were not caused by the second request.
- The engine log's two `images/pull` lines with 397 bytes each are pulls whose client went away (`Copying blob` was the last line sent). A client that disconnects cancels the download but, as far as the timings show, not an unpack already running: killed 31 s into a pull on the busy VM (still downloading), the engine had no image 7 min later (a whole pull took 176 s at that load); killed 31 s in on the quiet VM (download done), a retry took 179 s instead of 100 s (run 8), and two pulls at once both copy and unpack the layer, the later one in 184 s (run 7). The owner's sequence fits: the second request's unpack went on after its client left, so the third request at 17:04:13 found the layer and finished in 7 s. This is inferred from timings, not from Podman's code.
- Nothing here closed an idle stream: every pull through the unix socket (the launcher's clients use it) stayed connected through up to 1160 s of silence during `Copying blob`; the named pipe was not tested. So the early ends of the owner's two streams were most likely the client being stopped (Ctrl-C), not the relay.
- `docker.io` and `mirror.gcr.io` cost the same (runs 1 and 2); the network is not the cost: 48 MB from mirror.gcr.io to `/dev/null` inside a container takes 10 s including the container start.
- `runsc` used one core throughout, almost all of it one task in host file calls.

## Cause

CPU profile of run 1 (`RUNSC_CPUPROFILE`, the engine stopped with `podman-portable stop` to flush it): of 337 s of task time in system calls, 241 s were `gofer.(*winInode).hostDoRevalidation`, i.e. `winhost.Lookup` of every component of every path (`NtCreateFile` 184 s, metadata stream read 119 s), from `fstatat`, `openat`, `fchmodat` and `utimensat` of the layer unpack.

`runsc/boot/hostfolder_windows.go` mounts a bind mount in the revalidating mode unless the mount says `cache=watched` or `cache=exclusive` (ADR 0042 convention of remote-docker, docs/results/2c-fs-speed.md); only the container root defaults to trusting the cache (docs/results/1i-profile.md). The engine's store is a private folder that no Windows program edits, but `start-engine.ps1` and podman-portable's `spec_windows.go` mounted it with the default. In CI an open is about 0.1 ms, so the same work was 20 to 40 s and looked normal; on this VM it is 1 to 3 ms per open (the opens themselves, not the Sentry: the profile is in `NtCreateFile` and `ReadFile`).

With the store watched, what is left (run 4 profile, 67 s of task time) is the per-file work of the unpack: create 20 s, `fchmodat` 20 s (each one rewrote the metadata stream: two opens, a write and a time restore, even when the mode and owner did not change), `openat` 14 s, writes 9 s.

## Changes

| change | where | effect |
|--|--|--|
| the store is mounted `cache=watched` | `tools/windows/podman/start-engine.ps1` (CI engine); podman-portable `cmd/podman-portable/spec_windows.go` (to do there) | no revalidation; written through, so a killed engine loses nothing a revalidating mount would keep |
| a chmod/chown that changes nothing writes no stream | `winhost.(*FS).updateMeta` | most unpacked files (0644/0755 root, the mount's defaults) get no stream at all; ctime of a no-op chmod is not bumped |
| a negative entry or listing left from the cached mode is not trusted after the watch ends | `gofer/revalidate.go` (`revalidateStep`, `revalidateOne`), `getCachedChildLocked` | the engine panic of CI run 46191792611 (below) |
| the watch survives an overflow reported as an error (`ERROR_NOTIFY_ENUM_DIR`, `ERROR_MORE_DATA`) and logs why it ends; 1 MiB change buffer instead of 64 KiB (64 KiB where Windows refuses more, a network share) | `winhost/watch_windows.go` | fewer whole-cache drops under an unpack; why the CI watch ended was not identified, these two codes are a guess |

podman-portable needs both halves at once: `cache=watched` on its `/var/lib/containers` bind (not on `--share`, not on Linux) only together with a `GVISOR_WINDOWS_REF` that contains the revalidation fix, or a lost watch can crash the engine as in the CI run below.

`cache=exclusive` was measured too (runs 3): about as fast, but it is the write-back mode (the Sentry may write file data back later; in run 3 the data was on disk during the pull), so it was not chosen for a store that must survive a hard kill.

The engine panic: CI run 46191792611 (first commit, store watched) failed in one of 6 jobs (rewrite-fxsave, run 2, step 8): `nil pointer dereference` in `gofer.(*filesystem).revalidateStep` (revalidate.go:188). The runsc log shows two "change stream overflowed or ended" drops 3 s before. A watched mount that loses its watch goes back to revalidating (`watchEnded`), but revalidation assumes no negative dentries (they are never cached in that mode) and dereferenced one that the drop did not reach (the drop keeps dentries that mounts sit on, and the container mounts sit on the store). Test: `TestVFSRevalidatingAfterWatchedKeepsNoNegatives` (gofer); `TestNoOpChmodWritesNoStream` (winhost).

## Timings

Development VM, fresh store per run (`LOCALAPPDATA` pointed at a scratch folder; it must be short, see Open), launcher v0.4.0. "test" is `windows` at 9eda99853 with a local-only hook that adds a mount option to `/var/lib/containers` (the launcher's spec cannot be changed from outside), "fix" is this branch plus the same hook; both were put in place of the payload's `runsc.exe` (padded to its size, which is all the launcher checks). Seconds, wall time of the client command.

| # | runsc | store mount | command | secs |
|--|--|--|--|--|
| 1 | v0.4.0 | default (revalidating) | `podman pull docker.io/library/debian` | 370 |
| 2 | test | default | `podman pull mirror.gcr.io/library/debian` | 389 |
| 3 | test | cache=exclusive | pull docker.io | 113, 130 |
| 4 | test | cache=watched | pull docker.io | 99 |
| 5 | test | cache=watched | `podman run --rm debian true` | 128 |
| 6 | test | cache=watched | `podman run -t --rm debian true` | 117 |
| 7 | test | cache=watched | two pulls at once (2 s apart) | 107 and 184 |
| 8 | test | cache=watched | pull, client killed at 31 s, pull again | second: 179 (217 since the first) |
| 9 | fix | cache=watched | pull docker.io | 71 |
| 10 | fix | cache=watched | `docker run -ti --rm debian true` | 98 |
| 11 | fix | default | pull docker.io | 1162 (loaded, see below) |
| 12 | v0.4.0 | default | `docker run -ti --rm debian true` | 1159 (loaded) |
| 13 | final | cache=watched | `docker run -ti --rm debian true` | 151 (loaded) |
| 14 | final | default | pull docker.io | 862 (loaded) |

Runs 1 to 10 ran on a quiet VM, 21:39 to 22:36. From about 22:36 the VM was slower for everything (other sessions shared it; `runsc` got half the CPU time per wall second it had before): runs 11 to 14 are only comparable among themselves. "final" is the branch head (both commits) plus the hook; "fix" lacks the second commit (revalidation and watch changes), which does not touch the unpack path.

Split inside a container (test runsc, store watched): 48 MB blob from mirror.gcr.io to `/dev/null` with busybox wget, 10.0 s including the container start. Unpacking a tar of 4236 files (73 MB) from debian's `/usr`: 0.5 s onto a tmpfs, 80 s onto the container root (overlay whose upper layer is on the store); 1841 files: 0.3 s and 32 s. So small-file writes on the host folder are the cost on this VM; an apt build is the same kind of work, which is why acceptance step 5 took 433 s here.

CI, podman-windows `modes=native,rewrite,rewrite-fxsave runs=2`, step seconds per job (before: run 46058084568 on `windows`, 4 runs per mode):

| step | before | after (46191792611) |
|--|--|--|
| 2 pull (debian:12-slim) | 21-38 | 9-15 |
| 5 build-apt | 137-338 | 15-24 |
| 7 port-publish | 45-280 | 8-21 |

Second commit (bc593027e), run 46194101526, `runs=4`: all 12 acceptance jobs green; pull 8-18 s, build-apt 12-24 s, port-publish 8-13 s. windows-fs (46194079225, both new tests pass) and fs-flakes (46194086159) green. Third commit (698626c0c, the 64 KiB fallback of the watch buffer and this page): windows-fs green (46198670364); podman-windows was not rerun for it.

## Open

- A Windows program that holds a handle inside the store during a pull breaks it: with `du` walking the store, c/storage's rename of `tempdirs/.../0-addition` to the layer's `diff` failed with "permission denied" (Windows refuses to rename a directory while a file below it is open), in the watched and the exclusive run; the revalidating run 1 passed with `du`, but the rename path is the same in all modes. Defender, the indexer or a backup tool could do the same. A retry of a refused directory rename in `winhost.Rename` would cover short holds.
- What is left on the VM is about 1 to 3 ms per host open. Whether Defender's on-access scan is that cost needs the owner: an exclusion of the data folder, then the same run (whether the CI runners scan was not checked).
- If the watch of the store ends (seen once in CI; a watched pull on the VM with `--debug` logged no drop), the mount goes back to revalidating, the slow mode, until the engine restarts; without `--debug` nothing says so.
- A retry while an abandoned pull still unpacks does the work twice (Podman's behaviour); the launcher cannot change it, but it is worth one line in podman-portable's README ("a first pull can take minutes; interrupting and retrying makes it slower").
- podman-portable has no way to use another `runsc.exe`, and an AF_UNIX path over 108 bytes (a long `LOCALAPPDATA`) makes the engine fail to start (`bind: invalid argument`).
