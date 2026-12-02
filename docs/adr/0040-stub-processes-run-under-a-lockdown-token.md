# 0040. Stub processes run under a lockdown token

- Status: Accepted (decided under the owner's delegation, 2026-12-02: "every isolation gap is fixed")
- Date: 2026-12-02
- Supersedes in part: ADR 0005 (the Sentry stays a compatibility layer with the user's rights; the stubs do not)
- Results: docs/results/3m-security-boundary.md

## Context
- Guest code runs natively in stub processes. A guest that runs code the patcher never saw (a jump into the middle of an instruction, a raw `syscall` in writable and executable memory, ADR 0030/0031) or simply calls ntdll (same base in every process, found through `gs:[0x60]`) makes real NT system calls. Until now the stubs ran with the user's full token: in CI a guest created a file in the user's profile, read one, opened the Sentry process and another stub for writing, read HKCU, opened a named pipe with runsc's own security descriptor, and connected a TCP socket to a host loopback listener (TestStubEscape, all eight probes succeeded).
- The tripwire (instrumentation callback) is detection after the fact, only for returns into guest text, and a guest that runs NT code can unregister it.
- The stub imports nothing; it only waits on and signals events the Sentry duplicates in, and registers the tripwire on itself. The Sentry controls it through the handles from creation, which no token in the child can take away.
- Measured on the hosted runner (results 3m): a Chromium-style lockdown token starts the real stub and passes the full platform suite in all three modes; without a start-up impersonation token the stub dies in the loader (exit 0xC0000022, the family of the 0xC0000142 seen in phase 0); AppContainer and LPAC refuse the fixed-base stub image (`{Illegal System DLL Relocation}`); a relocatable copy starts in LPAC and denies everything including sockets, but each new stub takes about 210 ms instead of 4-6 ms, ASLR then puts the PEB in the guest range (needs ADR 0035), and all stubs would share one AppContainer SID.

## Decision
- Every stub is created with `CreateProcessAsUser` and a token derived from the Sentry's own (no privilege needed):
  - primary: all privileges removed except SeChangeNotify, every group deny-only (except the logon SID), restricting SIDs = {NULL SID}, low integrity at creation;
  - the main thread starts impersonating a restricted-same-access token at low integrity, so the loader can open KnownDlls and its directories;
  - when the anchor has parked, the Sentry removes that impersonation token and lowers the primary token to untrusted integrity. Guest threads (CreateRemoteThread) only ever run with the primary token.
- Creation attributes: win32k system calls disabled, extension points, non-system fonts and remote or low-label images blocked, system32 preferred; child process creation restricted; no handle inheritance; current directory `%SystemRoot%\System32` (not the Sentry's).
- All stubs of a Sentry are in one job: kill on job close, die on unhandled exception, all UI limits. If the Sentry's own job forbids nesting, the start is logged and continues.
- `WINSTUB_SANDBOX=off` (and `WINSTUB_SANDBOX_MITIGATIONS=0`, `WINSTUB_SANDBOX_JOB=0`) restores the old behaviour for diagnosis; the other variants (low, lockdown-noimp, appcontainer, lpac) stay selectable for measurements.
- Tests: TestStubEscape (a guest's NT calls; host-side effects checked), TestStubToken, TestStubHandles (the stub's handle table holds no process, thread, token or section handle and no file outside System32) run in windows-platform; the sweep step measures every variant as the runner admin and as a standard user.
- ADR 0035 (NtCreateUserProcess) must carry the same inputs: PsAttributeToken (primary token), the main thread's impersonation token set before resume as now, PsAttributeMitigationOptions, PsAttributeChildProcessPolicy, PsAttributeJobList. "Not registered with csrss" does not weaken these layers: tokens, mitigations, child policy and job are kernel objects and process attributes, csrss only tracks Win32 processes for console, shutdown and side-by-side state the stub does not use. The start-up impersonation token covers what kernelbase opens at init either way; if kernelbase's CSR connection fails under the lockdown token, it does so before the impersonation token is removed, which the sweep would show as a start failure.

## Consequences
- A guest that reaches the NT API from a stub can no longer open the user's files, registry, pipes, the Sentry or other stubs, nor start a process. What it still can (results 3m, "open"):
  - **Network:** a restricted token does not stop sockets (AFD does its own check); a stub can connect to host loopback services and the network as the user, bypassing the Sentry's NAT policy (host loopback off, ADR 0014). Only an AppContainer (WFP) or a host firewall rule (admin) closes that; LPAC's start cost is unexplained and over budget, so it stays a measured variant (node platform-stub-network-block).
  - **Kernel attack surface:** every NT system call remains reachable (win32k is off). A kernel bug is an escape, as for Chromium's renderers.
  - **The Sentry's shared memory:** a guest can write its own thread pages and control area at any time; the Sentry must treat them as hostile input (it already validates requests; not audited here).
  - **Recycled stubs (ADR 0022):** a guest with NT-level code can leave threads or patches in its stub, which a recycled stub hands to the next guest of the same Sentry. A Sentry is one sandbox (one pod), so this stays inside one trust domain; no recycling across Sentries exists.
- The Sentry itself still runs with the user's rights and opens host folders directly (ADR 0005). Confining it is not built (results 3m gives the options and costs): ACL grants for an AppContainer Sentry change the ACLs of the user's folders and break named pipes and loopback port publishing without a broker; a file broker is a redesign of every host open in winhost. Without a hypervisor-based platform the boundary is the Sentry's code plus the stub token, not a VM.
- Start cost is unchanged within noise (TestStubStart, 3-5 ms per new address space either way); system calls are not affected (they go through shared memory, not the token).
