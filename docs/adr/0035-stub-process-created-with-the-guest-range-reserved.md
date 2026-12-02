# 0035. The stub process is created with the guest range reserved

- Status: Accepted (by the owner, 2026-12-02, after the dev VM check: Stage 1 app check passed, Defender reported nothing, Windows 10.0.26300)
- Date: 2026-12-02

## Context
- Non-PIE executables linked by lld load at 0x200000; BOLT-ed ones (python-build-standalone) one page lower, at 0x1ff000. That covers every Bun-compiled program (Claude Code, opencode, very likely cline) and the Python uv downloads. Their first PT_LOAD is a fixed mapping below `GuestMin` (0x400000), so execve fails with ENOMEM (docs/results/3k-large-exec-enomem.md).
- [0x200000,0x400000) cannot simply be given to the guest. In every stub process, Windows puts the PEB and the main TEB in a 2 MiB reservation at the lowest free 2 MiB-aligned address, 0x200000, at a random offset inside it. That reservation cannot be released (`VirtualFreeEx`: invalid parameter). Results 1a called it a fixed Windows region and said the PEB and TEB were above 0x7000_0000_0000; both were wrong (spike s10).
- The region has to sit at the same place in every stub: spare, recycled and forked address spaces must be able to host any guest layout. ASLR moves it, but to a random address inside the guest range (s10: relocatable image, bottom-up and high-entropy policy). That fails the requirement. A larger stub image only pushes the region up to the next free 2 MiB, e.g. 0x400000, where GNU ld's executables load.
- No documented `CreateProcess` option places the PEB.
- `NtCreateUserProcess` with `PsAttributeMemoryReserve` reserves ranges before the kernel places the PEB and TEB. With [0x200000,0x7FFE0000) and [0x80000000,0x7000_0000_0000) reserved, the PEB and TEB land at 0x7000_0000_0000 + (below 2 MiB) in every start. Both reservations release cleanly (`VirtualFreeEx` MEM_RELEASE) while the process is suspended, and the process reaches its entry (s10, run 46855592287). A single reservation that covers KUSER_SHARED_DATA fails (0xC0000018).

## Decision
- By default (`WINSTUB_RESERVE_CREATE=0` turns it off), `createStub()` (`create_windows.go`, the one place stubs are created) makes the stub with `NtCreateUserProcess` (process parameters from `RtlCreateProcessParametersEx`, image name, the debug object of the controller thread (`DbgUiConnectToDbg`, `PsAttributeDebugObject`), suspended), passing the two reservations above.
- Before `reserve()`, the controller releases both reservations. Their range then becomes placeholders, as today. The stub's PEB and TEB sit at 0x7000_0000_0000, above the guest range.
- It also lowers `GuestMin` to the end of the stub's low area (`stubasm.LowGuest`, at package init). To admit 0x1ff000, that area ends at 0x1F0000: `FSVeneers` loses its top 64 KiB; the area is only the fallback since the 32 MiB `FSBig` exists. The tripwire's bound (`cmp $0x400000,%r10` in `asm_amd64.s`) is rewritten in the stub image to the new `GuestMin`. `GuestMin`, `FSVeneersSize` and `AreaHi` are variables for this; with `WINSTUB_RESERVE_CREATE=0` they keep the old values (guest range from 0x400000, CreateProcess), so that path is the one before this ADR.
- No fallback: a failing `NtCreateUserProcess` fails the address space (the guest sees ENOMEM, the cause goes to the engine's .err file as for any stub start failure). CreateProcess with the lowered `GuestMin` would put the PEB inside the guest range.
- The sandbox options (tokens, job, mitigations, child-process policy; branch security-boundary) go through the same `createStub()`; on this path they are PS attributes (`createStubReserved`'s extra).

## Consequences
- Bun-compiled programs and uv's Python can load. Their other limits are not yet measured: 135 MB of text against the text cache, `prefaultMax`, the trap table's 8192 sites.
- Stub creation depends on an undocumented native API and its attribute layout (phnt). A Windows build that drops or changes `PsAttributeMemoryReserve` makes every stub start fail; `WINSTUB_RESERVE_CREATE=0` is the way back. CI cannot see Defender (roadmap `platform-stub-blocked-by-defender`): a new way of creating processes may be scored differently by behaviour monitoring, and only the owner's machine can show that.
- The stub is not registered with csrss (CreateProcess does that). The stub imports nothing and has no console. s10's stub, created this way, ran to its entry. Threads, exit codes and Ctrl handling with the real stub are untested.
- `textreloc` (`AreaLo+2 GiB` reach) and `MapFile`'s range check follow the new `GuestMin` through the variable. Both are in files the text-reloc work is changing.
- Alternatives rejected: an ASLR'd stub (the region is random and inside the guest range); a larger stub image (the region moves to 0x400000); loading low-based executables elsewhere (an ET_EXEC has absolute addresses).
