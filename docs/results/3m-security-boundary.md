# 3m: the stub processes as a security boundary

Verdict: the stubs that run container code now run under a lockdown token, in a job, with win32k system calls and child processes off (ADR 0040, on by default). A guest that reaches the Windows API directly can no longer open the user's files, registry or pipes, the engine process or another stub, and the process policy forbids it child processes. All gates pass. Speed is unchanged: across 24 app rows, the median change against the old start is -2%. Every row is within noise except the postgres first start after a pull, which is bimodal on both sides (see Cost). Still open: a stub can open sockets and reach the network and the host's loopback services as the user. An LPAC AppContainer closes that, measured, but every stub then takes about 210 ms to start instead of 5 ms, and it needs ADR 0035; not shipped. Any NT system call is still reachable, so a Windows kernel bug is an escape. The engine process itself still has the user's rights. The README keeps "Not a security sandbox on Windows".

Nodes: `platform-stub-lockdown-token`, `platform-stub-network-block`, `platform-sentry-confinement`, `platform-hypervisor-backend` (parent `platform-windows-security-boundary`). Branch `security-boundary`.

## Threat model

Guest code runs natively in a stub process. It reaches the NT API without any patching gap in three ways:
- by calling ntdll, which is at the same address in every process and can be found through `gs:[0x60]`;
- with a raw `syscall` in writable and executable memory (ADR 0030, ADR 0031);
- by jumping into the middle of an instruction.

The tripwire sees only returns into guest text, after the call has run, and a guest can unregister it. The stub runs whatever token Windows gave it at creation.

`TestStubEscape` (windows-platform) is such a guest. Through the ntdll call helper it makes the calls below, and the test checks the host-side effect. The "before" rows ran with `WINSTUB_SANDBOX=off` and `WINSTUB_ESCAPE_EXPECT=open` (runs 46864038729 and 46869328312, as the runner admin). The "after" rows ran under lockdown with mitigations and the job (46869328312, 46872021117; as a standard user too in 46901820973, same results).

| a guest's direct NT call | before (the user's token) | after (lockdown) |
|---|---|---|
| create a file in the user's profile (`NtCreateFile`) | success, the file appears | 0xC0000022, no file |
| read a file in the user's profile | success | 0xC0000022 |
| open the engine process for VM write and thread creation | success | 0xC0000022 |
| open another stub | success | 0xC0000022 |
| HKCU `Software`, HKLM `CurrentVersion` | open | 0xC0000022 |
| named pipe with runsc's control-pipe security descriptor | open | 0xC0000022 |
| child process | possible | child-process policy on (read back from the engine side) |
| win32k system calls | possible | disabled (`ProcessSystemCallDisablePolicy`) |
| TCP connect to a host loopback listener (AFD bind and connect) | accepted | **accepted (open)** |
| stub's handle table | the engine's working directory, `BaseNamedObjects`, events | events, `\KnownDlls`, System32 as current directory; no process, thread, token, section or user file; 9 handles of access 0x804 cannot be duplicated and are not typed (the same 9 with the old start) |
| any NT system call (kernel attack surface) | reachable | **reachable (open)** |

Token as the engine reads it (`TestStubToken`): before, integrity 0x3000, 24 privileges, not restricted; after, integrity 0 (untrusted), 1 privilege, restricted, in our job.

The engine process (Sentry) is unchanged. It runs as the user, opens host folders directly (ADR 0005) and serves the pipes. A guest reaches it only through the shared-memory protocol and the system calls it emulates. A bug there runs code with the user's rights, as on Linux before seccomp.

## Variants measured

The sweep step of windows-platform tries every variant on the hosted runner (Windows Server 2025, 4 vCPUs), each as the runner admin and as a standard user (runs 46864038729, 46869328312, 46872021117, 46901820973 for the standard user and the relocatable AppContainer stub):

| variant | starts | probes denied | notes |
|---|---|---|---|
| `low` (phase 0 S4 V1: no privileges, Administrators deny-only, low integrity) | yes | create, Sentry, other stub, pipe | still reads the profile and HKCU (low integrity only blocks writes) |
| `lockdown` (NULL restricting SID, every group deny-only, low integrity, start-up impersonation token, then untrusted) | yes | all but the network | chosen |
| `lockdown-noimp` (no start-up impersonation token) | no: the stub exits 0xC0000022 in the loader | | the start-up token is needed; phase 0's 0xC0000142 deaths are the same kind of failure |
| `appcontainer`, `lpac` with the fixed-base stub | no: `{Illegal System DLL Relocation}` (0xC0000269) at creation | | cmd.exe starts in the same AppContainer (exit 7); every fixed-base image fails (0x7100_0000_0000 and 0x140000000) |
| `appcontainer`, `lpac` with a relocatable copy of the stub | yes, about 210 ms per new address space (lockdown: 4-6 ms); no recycled stubs in the timing | appcontainer: create, read, Sentry, pipe, TCP connect (WFP: 0xC00000B5 after 23 s); lpac: all of those plus HKCU, HKLM and the AFD socket itself | another stub of the same AppContainer opens (one SID for all stubs); plain appcontainer still reads HKCU/HKLM; ASLR puts the PEB, TEB and stack in the guest range (results 3k), so production needs ADR 0035; the standard user could not grant the AppContainer on a stub in a folder it cannot change (C:\ciin) |

The mitigations (win32k off, extension points, fonts, remote and low-label images, prefer system32, child process restricted) and the job (kill on close, die on unhandled exception, all UI limits) changed no result.

Under lockdown with mitigations and the job, the whole platform suite passes in native, rewrite and rewrite-fxsave (run 46869328312). That includes TestTripwire, which needs the instrumentation callback to register under the restricted token, and TestRecycle.

## Cost

- Stub start, `TestStubStart`, new address space: 3.0–4.8 ms under lockdown, 3.1–4.7 ms with `off`, in the same runs. No difference.
- System calls go through shared memory and the debugger, not through the token, so there is no per-call cost.
- Apps, windows-profile appspeed. `native` and `native2` = lockdown; `sbxoff` and `sbxoff2` = the old start (`WINSTUB_SANDBOX=off`: user token, no mitigations, no job); same runner; median of 3 each (run 46908863913).
  - Median change over 24 rows: -2% (lockdown faster).
  - Every row is within the run-to-run spread, except postgres "first starts after the pull": lockdown 10.37 s and 9.89 s, old start 5.93 s and 9.21 s.
  - Its samples are bimodal in both arms: lockdown 10.4, 10.8, 5.1, 12.0, 9.9, 6.1; old start 6.4, 5.3, 5.9, 9.2, 10.5, 5.3.
  - In run 46872227980 (token only) the same row was 6.94 s against 6.93 s. The steady rows (postgres last in the set: 4.86/4.71 against 5.20/5.20; initdb + start; pgbench) show no cost.
  - Stub start (TestStubStart) is the same in both. Run 46932533931 alternates the two, three times each, on one runner. First start after the pull: median 7.94 s under lockdown, 8.53 s with the old start (9 samples each, 5.2-12.8 s on both sides). pg_start and pgbench -i show no cost either. So the row is noise, not lockdown cost. That run's stage2-check is red only because its columns are not named native/rewrite: every row is "missing".
  - stage2-check: 3 FAIL in 46908863913, all on that first-start row and in every mode, rewrite and rewrite-fxsave included: native 4.49x, rewrite 3.01x, rewrite-fxsave 3.06x, threshold 3x. That run's Linux reference ran on a faster CPU (EPYC 9V45; Windows CPU-loop ratio 1.46-1.74x, against 0.93x in the earlier run). The old start's sbxoff2 (9.21 s, 3.99x) would fail the same row. 0 FAIL in 46872227980.
  - Run 46872227980's red status is the v0.3.0 comparison leg ("Could not find or load main class"), since fixed on windows.
- Gates on the lockdown default: windows-platform 46872021117, windows-sentry-guests 46872074447 (log: `winstub: sandbox lockdown mitigations=1 job=1`, `job assigned`), windows-runsc 46872120824, podman-windows 46872181484 (native, rewrite, rewrite-fxsave): all success; again on d1599492c (46908662365, 46908724643, 46908764543, 46908825749); windows-platform on the rebased head (46932537748): success.

## What remains open, and the options

- **Network from a stub** (node `platform-stub-network-block`). AFD does its own access check, and a restricted token does not stop a socket. Two ways to close it:
  - An LPAC stub without network capabilities: measured, it denies the AFD socket and every other probe. It costs about 205 ms more per new stub (4-6 ms now), shows no recycled-stub fast path in the timing, needs ADR 0035 for the PEB placement of a relocatable image, and needs one AppContainer per engine (all stubs share a SID, so a stub can open another engine's stubs). Over the 10% budget for fork-heavy loads (postgres starts dozens of processes), so not shipped; the 210 ms is not yet explained.
  - A Windows Firewall rule for the stub executable, which needs an administrator once.
- **Kernel attack surface.** Every NT system call stays reachable. win32k is off, but no Windows policy filters the NT table for an ordinary process. This is the same exposure as a Chromium renderer.
- **The engine's rights** (node `platform-sentry-confinement`). Options, none built:
  - An AppContainer Sentry with grants for the store and the share. It rewrites the ACLs of the user's folders, cannot serve the user's named pipes, and cannot accept loopback connections for published ports without an admin exemption. So it needs a broker for pipes and ports.
  - A file broker that opens every host file for the Sentry. Relative opens are checked against the caller's token, so the broker must handle every open, create, rename and link. That is a round trip per open, estimated at 20–40 µs, and a redesign of winhost.
  - A write-restricted Sentry token. It limits writes to granted folders but leaves reads open.
- **A hypervisor platform** (node `platform-hypervisor-backend`, parked). Guest code in a WHP partition, with the Sentry as its host, like gVisor's KVM platform. This is the only real boundary. Estimated at months of work, and it needs virtualization enabled, which this project avoids by design.
- **The shared pages.** A guest can write its thread pages and control area at any time. The Sentry treats them as requests and reads registers from them, and it is not audited as hostile input.
- **Recycled stubs (ADR 0022).** A guest that runs NT code can leave threads in its stub for the next process of the same engine. Within one engine (one pod) that is one trust domain.

## Reproduce

`gh workflow run windows-platform --ref security-boundary -f only=Stub` runs the probes and the variant sweep; the summary is `sandbox.txt` in the `sandbox-variants` artifact.
