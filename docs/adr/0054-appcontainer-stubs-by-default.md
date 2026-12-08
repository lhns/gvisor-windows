# 0054. AppContainer stubs by default

- Status: Accepted (owner decision, 2026-12-08)
- Date: 2026-12-08
- Supersedes in part: ADR 0040 (its default variant; the lockdown token, mitigations, job and start-up impersonation stay, and the AppContainer token is built from them)
- Builds on: ADR 0050 (AppContainer stubs on the reserved creation)

## Context
- Under ADR 0040's lockdown token a guest that reaches the NT API can still open TCP and AF_UNIX sockets and connect to host loopback listeners (AFD ignores restricted tokens; results 3m, TestStubEscape).
- ADR 0050 made AppContainer (LPAC) stubs work on the reserved creation at the cost of a lockdown stub: 3.0 to 4.4 ms per new stub, apps and fork-heavy loops within noise (results 3z). The merge speed gate (ADR 0052) showed no cost either.
- A low-box token needs the engine-built token and so the reserved creation (ADR 0035); with `WINSTUB_RESERVE_CREATE=0` it cannot be used.

## Decision
- The default of `WINSTUB_SANDBOX` is `appcontainer` (`parseSandbox`, sandbox_windows.go).
- `lockdown` stays a documented opt-in fallback (`WINSTUB_SANDBOX=lockdown`) with its own CI legs (`-lockdown`); `off` stays for diagnosis.
- At engine start the platform creates one stub under the selected sandbox (self-test, with the same retries as `NewAddressSpace`). A failure stops the start with a message naming `WINSTUB_SANDBOX=lockdown`; there is no silent fallback, which would drop the network block. The stub is kept for the first address space.
- `WINSTUB_RESERVE_CREATE=0` with `WINSTUB_SANDBOX` unset is an error that tells the user to set `WINSTUB_SANDBOX=lockdown` (a one-line switch, `noReserveSandbox`, makes it fall back to lockdown with a log line instead).

## Consequences
- A guest that reaches the NT API can no longer open sockets, reach host loopback services, or read HKCU and HKLM by default (ADR 0050's consequences now apply to every default install).
- A host where low-box tokens or the relocatable stub image do not work (policy, antivirus) fails at start instead of in the guest; the user can opt into lockdown.
- The release after this one, with no problem reports, retires the lockdown name and its legs; the lockdown token machinery stays, since the low-box token is built from it.
