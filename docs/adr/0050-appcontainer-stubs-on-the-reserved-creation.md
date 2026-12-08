# 0050. AppContainer stubs on the reserved creation (opt-in)

- Status: Accepted (owner, 2026-12-08; the default since ADR 0054)
- Date: 2026-12-04

## Context
- Under the lockdown token (ADR 0040) a guest that calls the NT API directly can still open TCP and AF_UNIX sockets: AFD does its own access check and ignores a restricted token. Results 3m measured that an LPAC AppContainer stub denies the socket too, but each new stub then took about 210 ms instead of 4 to 6 ms, all stubs shared one AppContainer SID (a stub could open another), and the fixed-base stub failed with `{Illegal System DLL Relocation}` (0xC0000269).
- Results 3z split the 210 ms (run 47240957129, traced starts): the AppContainer is not the cost. Profile and grants take 8 ms once per engine, CreateProcess with the AppContainer 1.7 to 2.4 ms per stub. The rest, 120 to 160 ms, is in the stub's loader between the ntdll and kernel32 loads. It appears with the relocatable image and ASLR on, also without an AppContainer (122 to 155 ms), and goes away with ASLR off (3.5 to 5 ms, AppContainer included). With ASLR on, the kernel also scatters allocations into the guest range, which is why 3m saw no recycled stubs.
- A low-box token always makes the kernel relocate the image, whatever the creation path or mitigation flags (0xC0000269 with `NtCreateUserProcess` too, and with forced relocation off).
- CreateProcess builds the low-box token in user mode, so ADR 0035's reserved creation could not use it.

## Decision
- `WINSTUB_SANDBOX=appcontainer` (off by default; the default stays lockdown): the engine builds the low-box token itself with `NtCreateLowBoxToken` from the lockdown tokens (primary and start-up impersonation token), and passes it to `NtCreateUserProcess` as the token attribute together with the all-application-packages opt-out (LPAC), the mitigations and the job (`appcontainer_windows.go`).
- Each stub gets a fresh random package SID (S-1-15-2 and seven random sub-authorities). No AppContainer profile is created, so nothing is registered, granted or left behind, and two stubs cannot open each other. It costs 0.1 to 0.2 ms per stub.
- The stub runs as a relocatable copy of its image (kept next to the stub, like it: `stubFile`), with bottom-up and high-entropy ASLR off, so the kernel places the PEB, TEB and stack where it does for the fixed-base stub.
- For all variants, the creation reserve starts at the stub area (0xC0000) instead of 0x200000, and the guest-range hole grows to [0x7FFE0000,0x80240000): an AppContainer stub's stack usually follows its 2 MiB block, and one of its low blocks moves around below 0x200000 (results 3z's layout census).

## Consequences
- A guest that reaches the NT API can no longer open an AFD socket, connect to a host loopback listener, or read HKCU and HKLM, besides everything lockdown already denied (TestStubEscape, admin and standard user).
- A new stub starts as fast as under lockdown (3.0 to 4.4 ms against 2.7 to 3.9 ms in run 47240957129); recycled stubs and spares work as before.
- Apps and fork-heavy loops run as under lockdown: app table median 0.0%, dyn-forkexec within +-8.3% per loop over both run orders, geometric mean -0.3% (runs 47337248294, 47369380514; results 3z).
- The guest loses 256 KiB more at 0x80200000 in every variant, the default included (the layout is kept the same for all so recycling and the hole cover one layout).
- The image of the stub is no longer fixed-base under this variant; its code has no absolute references into the image, so it needs no relocation entries.
- Any NT system call stays reachable (kernel attack surface), and the engine keeps the user's rights (results 3m).
