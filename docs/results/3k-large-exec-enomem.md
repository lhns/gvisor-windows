# 3k: native harness binaries fail with ENOMEM

Verdict: the cause is the load address, not the size. Claude Code, opencode and the Python that uv downloads are non-PIE executables based at 0x200000 (lld's default; Python is BOLT-ed, at 0x1ff000). The engine's guest range starts at 0x400000, so the loader's fixed mapping of their first segment fails with ENOMEM. The range below is not free: Windows puts every stub's PEB and main TEB in a 2 MiB reservation at 0x200000 that cannot be released. Since ADR 0035 (on by default; `WINSTUB_RESERVE_CREATE=0` turns it off) the stub is created by `NtCreateUserProcess` with the guest range reserved, the PEB and TEB land at 0x7000_0000_0000, and the guest range starts at 0x1F0000: `claude --version` prints `2.1.334 (Claude Code)` and uv's Python runs in all three modes, opencode runs natively. opencode still crashes in the rewrite modes, on `call *%fs:` instructions, a separate gap.

Node: `platform-large-exec-enomem`. Branch `engine-exec-enomem`.

## Reproduction

- Two static guests built from `test/guests/hello.S` with `-Wl,-Ttext-segment=0x200000` and `0x1ff000` (`lowbase_asm`, `lowbase1ff_asm` in windows-sentry-guests), and a dispatch-only step running the real `@anthropic-ai/claude-code-linux-x64` binary (`only=claude`).
- Red run [46850173709](https://github.com/lhns/gvisor-windows/actions/runs/46850173709), the same in native, rewrite and rewrite-fxsave:
  `elf.go:288] Error mapping PT_LOAD segment {... Vaddr:0x200000 ...} at 0x200000: out of memory` → `failed to load /guest: out of memory`. Claude Code fails the same way on its first PT_LOAD (0x200000, 33 MB, read-only). `hello_asm`, the same code at 0x400000, passes. The ENOMEM comes from `mm.findAvailableLocked`: a fixed mapping outside [MinUserAddress, MaxUserAddress) gets ENOMEM. No Windows error is involved.
- Program headers, read from the published packages:

| binary | type | first PT_LOAD | size |
|---|---|---|---|
| claude 2.1.334 (Bun) | ET_EXEC | 0x200000 | 417 MB |
| opencode-linux-x64 1.19.6 (Bun) | ET_EXEC | 0x200000 | 216 MB |
| python-build-standalone 3.14.10 `bin/python3.14` | ET_EXEC | 0x1ff000 | 79 MB |
| cline | not checked (the npm package does not carry the binary) | | 161 MB |

## What is at 0x200000 (spike s10)

`test/spikes/windows/s10` starts winstub's stub image as winstub does (suspended, debugged) and queries it. Runs [46852232059](https://github.com/lhns/gvisor-windows/actions/runs/46852232059), [46853912623](https://github.com/lhns/gvisor-windows/actions/runs/46853912623), [46854903665](https://github.com/lhns/gvisor-windows/actions/runs/46854903665), [46855592287](https://github.com/lhns/gvisor-windows/actions/runs/46855592287).

- [0x200000,0x400000) is one private 2 MiB reservation. Three pages in it are committed at a random offset: the PEB, then the main TEB (`NtQueryInformationProcess`/`Thread`, e.g. PEB 0x231000, TEB 0x232000). `VirtualFreeEx` refuses it (invalid parameter). Results 1a listed it as a fixed Windows region and placed the PEB and TEB above 0x7000_0000_0000. Both were wrong.
- Below it: the process parameters (0x10000), the API set map (0x30000), the initial stack (0x50000-0x90000) and two small regions at 0x90000 and 0xA0000.
- The placement rule: the reservation goes to the lowest free 2 MiB-aligned address. A stub image placed at [0x200000,0x400000) moves it to 0x400000.
- A relocatable stub (DYNAMIC_BASE, HIGH_ENTROPY_VA), or the bottom-up and high-entropy ASLR creation policy, moves it (with the stack and the image's other early allocations) to random addresses between about 6 GiB and 3 TiB. That address is inside the guest range and differs per process, so a forked or recycled address space could not host the parent's layout.
- `NtCreateUserProcess` with `PsAttributeMemoryReserve`:
  - [0x200000,0x400000) reserved: the PEB moves to 0x400000.
  - [0x200000,0x7FFE0000) and [0x80000000,0x7000_0000_0000) reserved: the PEB and TEB land in [0x7000_0000_0000, +2 MiB) in all five starts. Both reservations release while the process is suspended, and the stub runs to its entry.
  - A reservation that covers KUSER_SHARED_DATA fails (0xC0000018).

## The switch (ADR 0035)

Built first behind `WINSTUB_RESERVE_CREATE=1` (the measurements below, CI legs with a `-reserve` suffix), then made the default after the owner's dev VM check (Stage 1 app check passed, Defender silent, Windows 10.0.26300); `WINSTUB_RESERVE_CREATE=0` keeps the old path (CI suffix `-noreserve`). `createStub()` in `create_windows.go` is the single place stubs are created (the same seam as branch security-boundary). `stubasm.LowGuest` sets `GuestMin` to 0x1F0000 and shrinks the low %fs veneer area from 448 to 384 KiB; the tripwire's `cmp $0x400000,%r10` in the stub image is rewritten to the new bound. Off, the layout and `CreateProcess` are as before.

| check | switch on | switch off |
|---|---|---|
| windows-platform (incl. new `TestLowGuestRange`) | [46867812183](https://github.com/lhns/gvisor-windows/actions/runs/46867812183) green | [46869420620](https://github.com/lhns/gvisor-windows/actions/runs/46869420620) green (test skipped) |
| windows-sentry-guests: all guests, `lowbase_asm` and `lowbase1ff_asm` required | [46871333803](https://github.com/lhns/gvisor-windows/actions/runs/46871333803) guests green | [46873491637](https://github.com/lhns/gvisor-windows/actions/runs/46873491637) green (the two known) |
| windows-runsc | [46867881552](https://github.com/lhns/gvisor-windows/actions/runs/46867881552) green | [46871365780](https://github.com/lhns/gvisor-windows/actions/runs/46871365780) green |
| podman-windows, 3 modes | [46871307726](https://github.com/lhns/gvisor-windows/actions/runs/46871307726) green (`WINSTUB_RESERVE_CREATE=1` printed) | [46873433476](https://github.com/lhns/gvisor-windows/actions/runs/46873433476) green |

The real programs, switch on (run 46871333803, step "Non-PIE programs"):

| program | native | rewrite | rewrite-fxsave |
|---|---|---|---|
| claude 2.1.334 `--version` | `2.1.334 (Claude Code)` | same | same |
| opencode 1.19.6 `--version` | `1.19.6` | SIGSEGV | SIGSEGV |
| python-build-standalone 3.14 (json, sqlite3, ssl) | ok | ok | ok |

- %fs veneers in rewrite-fxsave: claude 1.5 MB, opencode 1.7 MB and python 1.6 MB of the 30 MB big area, 0 bytes of the low area (384 KiB after the shrink). The podman acceptance in rewrite-fxsave peaks between 1 and 2 MiB of the big area and never reaches the low area, with the switch on ([46875190358](https://github.com/lhns/gvisor-windows/actions/runs/46875190358)) and off (46873433476). The low area is used only once the big area is full.
- opencode in the rewrite modes: `call *%fs:0xffffffffffffca18` at 0x1ce952b ran unrewritten (tripwire) and faulted. The binary has 158 `call/jmp *%fs:disp32` instructions; `rewritableFS` refuses call and jmp, and these sites reach neither a veneer nor the debugger. This affects all %fs-indirect branches in rewrite mode, at any load address.

## Open

- `call/jmp *%fs:` in rewrite mode (opencode).
- `lowbase_asm` and `lowbase1ff_asm` are required, known failures on `-noreserve` legs.
