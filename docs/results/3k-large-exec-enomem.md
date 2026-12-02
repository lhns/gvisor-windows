# 3k: native harness binaries fail with ENOMEM

Verdict: the cause is the load address, not the size. Claude Code, opencode and the Python that uv downloads are non-PIE executables based at 0x200000 (lld's default; Python is BOLT-ed, at 0x1ff000). The engine's guest range starts at 0x400000, so the loader's fixed mapping of their first segment fails with ENOMEM and execve returns it. The range below 0x400000 is not free: Windows puts every stub's PEB and main TEB in a 2 MiB reservation at 0x200000, and that reservation cannot be released. A spike shows a way out, `NtCreateUserProcess` with the guest range reserved, which puts the PEB and TEB at 0x7000_0000_0000. That is an undocumented API, so it is ADR 0035 (proposed), not built. `claude --version` still fails.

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

## Open

- Owner decision on ADR 0035: build it, or accept that lld-linked non-PIE programs do not run.
- Once they load: Claude Code has 135 MB of text, against the text cache bounds, `prefaultMax` and the trap table's 8192 sites. Untested.
- `lowbase_asm` and `lowbase1ff_asm` are marked known failures, so the gate stays green until the fix lands.
