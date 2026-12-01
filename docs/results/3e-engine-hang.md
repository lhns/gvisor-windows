# 3e: The engine hang after an idle wait

Verdict: the pgstart hang was not the engine but `runsc memdump`: the control pipe of `runsc run` had no buffer, and a request of exactly 65 bytes left the client and the sandbox each waiting for the other to read; with 64 KiB pipe buffers the new runsctest case `ctlpipe` answers requests of 62 to 67 and 126 to 131 bytes, which hung at 65 bytes before; the podman-portable hang (a `docker run` with no memdump) is not explained by this and stays open.

Nodes: `platform-engine-hang-after-idle`, `platform-docker-run-hang-clean-machine`. Branch `engine-hang`.

## The two hangs

- **pgstart, round `rewrite:Idle=120`** of [46518102819](https://github.com/lhns/gvisor-windows/actions/runs/46518102819) (results 3d). After the pull and the 120 s wait the script printed `AT ... runs`, then called `runsc memdump podman-ci C:\ci\out\mem-rewrite-idle120-main0`, then the first `podman run`. The memdump files were complete, the API log has no request after the pulls, and `run-as-standard-user` killed the round after 2400 s. The `At` line comes before the memdump, so the call that never returned may as well have been the memdump.
- **podman-portable `ci`, `clean-machine`**, run 46514590915 attempt 1 (pin 45b330f1a), step "Single exe and zip launcher as a standard user", `ci/clean-machine-test.ps1` at 043e401.
  - At 21:57:07 the installed launcher's first client call started the engine (`wrapped podman: stdout [6.2.0], stderr [podman-portable: starting the engine]`, line 143).
  - Lines 147 to 152 print nothing when they pass: `run --rm sh -c 'exit 42'`, `run -i --rm cat` and `ps -a --format json`.
  - `docker compose version` (line 153) printed `Docker Compose version v2.29.7` at 21:57:09.
  - The next call is line 155, `& "$bin\docker.exe" run --rm alpine echo ok`: the launcher as the docker shim, then docker.exe over `\\.\pipe\podman-ci-std-default`. Nothing more was printed until `run-as-standard-user: timed out after 2100 s` at 22:30:56.
  - The stuck call was that `docker run`, or one of the silent calls just before it.
  - The engine log cannot help: the job uploads no artifact, and the engine's log stays in `C:\Users\ci-std\AppData\Local\podman-portable\instances\default` on the runner.
  - The rerun (attempt 2) passed.

## History

The last 200 runs of `podman-windows`, `windows-runsc`, `windows-platform`, `windows-sentry-guests` and `windows-profile`, and 62 runs of podman-portable `ci`, back to 2026-11-27:
- Hangs were frequent on 11-27 between 03:13 and 09:30 UTC (about 20 `podman-windows` acceptance runs, one `windows-runsc` run), on code long before 45b330f1a.
- None after that for about 3.5 days, until the two above.

So the two hangs came right after 45b330f1a, but the pgstart one turned out to depend on a file name's length, not on that merge (below).

## What was run

A stress job (`windows-profile`, `jobs=stress`, `tools/windows/podman/stress-run.ps1`), as the standard CI user, legs native and rewrite, each with `WINSTUB_TRIPWIRE=1` and `0`. Each cycle starts a fresh engine (`start-engine.ps1 -Quiet`, as pgstart). The cycle kinds take turns:
- pull: a fresh store, pulls of alpine, postgres:16 and python:3.12-slim, an idle wait, a memdump, then the first run (the pgstart round);
- quick: start, three runs, stop;
- idle: three runs between idle waits of 60 to 120 s.

The runs alternate between podman over the unix socket and docker.exe over the pipe. A run or memdump over its time limit is a hang. It gets:
- `runsc memdump -stacks` (new: the goroutines, then the winstub state, whose first lines take no lock);
- a version call over each transport;
- the engine's own goroutine dump at 600 s of uptime (`RUNSC_HANG_DUMP`, set for pull cycles);
- the memdump client's own goroutine dump at 60 s.

| Run | What | Result |
|---|---|---|
| [46594934037](https://github.com/lhns/gvisor-windows/actions/runs/46594934037) | 140 min per leg | native: 57 runs per leg, 0 hangs, mean 1.0 to 1.1 s, after an idle wait 1.1 s; rewrite, tripwire on and off: the script stopped in cycle 1 for 3 h, after the memdump had written its files |
| [46624144387](https://github.com/lhns/gvisor-windows/actions/runs/46624144387) | 30 min, memdump with a time limit | all four legs: the memdump got no answer in 120 s (rewrite in cycle 1, native in cycle 13 after cycles 1, 5 and 9 took 0.1 s); `memdump -stacks` answered in 1 s; podman and docker `version` answered |

## The cause

In 46624144387 both sides of the hung memdump were caught:
- The client (`memdump-client-c1.txt`) waited in `call` on its first write, the request of 0x41 = 65 bytes.
- The sandbox (`engine-c1-600s.txt`) had run the memdump and had waited for 9 minutes in `serveRunControl`, writing its 12-byte answer.

`serveRunControl` created its pipe with no buffer sizes. On a pipe without a buffer a write completes only once the other side has read all of it. The request is a JSON object and a newline. The sandbox's decoder read the object, ran the dump and wrote its answer, while the client's write still waited for its last byte. The dumps show both waits. That the unread byte is the newline is inferred from the lengths:

| Request (memdump path) | Bytes | |
|---|---|---|
| `C:\ci\out\mem-rewrite-idle120-main0` (the pgstart hang) | 65 | hung |
| `C:\ci\out\stress-rewrite-tw1\mem-1`, `...-tw0\mem-1` | 65 | hung |
| `C:\ci\out\stress-native-tw1\mem-13`, `...-tw0\mem-13` | 65 | hung |
| `C:\ci\out\stress-native-tw1\mem-9` | 64 | answered |
| `C:\ci\out\mem-native-idle120-main0` | 64 | answered |
| `C:\ci\out\mem-rewrite-fxsave-idle120-main0` | 72 | answered |

The new runsctest case `ctlpipe` sends memdump requests of 62 to 67 and 126 to 131 bytes, each with 30 s to answer. On the code before the fix ([46630975068](https://github.com/lhns/gvisor-windows/actions/runs/46630975068)), 62, 63 and 64 bytes were answered and 65 got none (`--- FAIL ctlpipe: memdump with a request of 65 bytes: no answer in 30 s`).

**Fix:** the pipe now has 64 KiB buffers, as the create/start control pipe and the pipe forwarder already had.

Nothing in the platform is involved: the hang came with the tripwire off and in native mode, and the engine answered its API throughout. The idle wait mattered only because pgstart's memdump came after it. The same holds for rewrite mode: it hung first only because its label made the path 65 bytes in cycle 1.

## Still open: the podman-portable hang

The launcher talks to this pipe only for `kill` (about 26 bytes), and the clean-machine script calls no memdump, so this cause does not reach that hang. It stays open (node `platform-docker-run-hang-clean-machine`). For its next occurrence to leave evidence, podman-portable's clean-machine job would have to upload the engine's log folder when it fails, and could start its engine with `RUNSC_HANG_DUMP` (a podman-portable change, not made here). On this side the diagnostics stay in place:
- `runsc memdump -stacks`;
- `RUNSC_HANG_DUMP` of the engine;
- the stress job.

None of them costs anything unless it is called or its variable is set.

## Gates on the fix

The code is at `05c97b9e8` in every gate run. Later commits change only the stress script, its workflow job and docs.

| Gate | Run | Result |
|---|---|---|
| `windows-runsc`, whole suite with `ctlpipe` | [46631927831](https://github.com/lhns/gvisor-windows/actions/runs/46631927831) | success |
| `windows-sentry-guests` | [46631920556](https://github.com/lhns/gvisor-windows/actions/runs/46631920556) | success |
| `podman-windows`, modes native, rewrite, rewrite-fxsave | [46631933098](https://github.com/lhns/gvisor-windows/actions/runs/46631933098) | success |
| `windows-platform` | [46631914889](https://github.com/lhns/gvisor-windows/actions/runs/46631914889) | failure: `TestFSRealWindows/text_0x300000000`, 3 of 371 cases differ |
| `windows-platform`, `only=^TestFSRealWindows$`, on `windows` (`c93120c4e`) | [46633799697](https://github.com/lhns/gvisor-windows/actions/runs/46633799697) | success |
| `windows-platform`, `only=^TestFSRealWindows$`, on `engine-hang` | [46633806073](https://github.com/lhns/gvisor-windows/actions/runs/46633806073) | success |
| `windows-platform`, whole suite again | [46635217901](https://github.com/lhns/gvisor-windows/actions/runs/46635217901) | success |
| `windows-profile` stress, `Minutes=60`, a hang fails the job (`84c801ecc`) | [46632377841](https://github.com/lhns/gvisor-windows/actions/runs/46632377841) | success, 0 hangs |

The `TestFSRealWindows` failure was cases 170 to 172:
- The code was `mov $-0x66b680,%rdx; lea 0x28(%rax),%rdi; mov %rdi,%fs:(%rdx)`, from real Windows code windows with the text at 0x300000000.
- Rewrite mode got signal 11 where native ran to the end.

It did not come back in the three runs after it, on either branch. The %fs rewriting it tests is not touched here, so it is counted as a flake.

The stress gate ran 60 minutes per leg, 749 runs in all, with no hang:

| Leg | Runs | After an idle wait | First of an engine | Cycles | Memdumps |
|---|---|---|---|---|---|
| native, tripwire off | 191 | 31 | 41 | 41 | 11 |
| native, tripwire on | 187 | 30 | 39 | 39 | 10 |
| rewrite, tripwire off | 187 | 30 | 39 | 40 | 10 |
| rewrite, tripwire on | 184 | 29 | 39 | 39 | 10 |

Every leg sent the 65-byte memdump requests that had hung before: `mem-1` in the rewrite legs and `mem-13` in the native legs. Each was answered in 0.1 s.

## Changes

- `runsc/winrunsc/control_windows.go`: 64 KiB buffers on the `run` control pipe; the request has `stacks`.
- `runsc/winrunsc/memdump_windows.go`: `memdump -stacks` writes `<prefix>.stacks.txt` (goroutines first, then `winstub.DumpState`).
- `pkg/sentry/platform/winstub/dump_windows.go`: each address space's pid, dead flag, event count and last debug event come first, without the address space's locks.
- `tools/windows/runsctest/ctlpipe_windows.go`: the case `ctlpipe`.
- `tools/windows/podman/stress-run.ps1`, `.github/workflows/windows-profile.yml`: the stress job (`jobs=stress`, input `stress_opts`).
