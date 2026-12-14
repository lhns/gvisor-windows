# 0043. Stub creation reserves only the low guest range

- Status: Accepted (owner, 2026-12-03; amends the reservations of ADR 0035; amended by ADR 0050: the creation reserve starts at the stub area and the guest-range hole grows)
- Date: 2026-12-03

## Context
- ADR 0035 creates each stub with `NtCreateUserProcess` and reserves [0x200000,0x7FFE0000) and [0x80000000,0x7000_0000_0000), so the kernel puts the PEB, first TEB and stack above the guest range.
- On the merge train a stub start took 285 to 304 ms instead of 4 to 7 ms (windows-platform `STUBSTART`, run 47108090621), and the runsc openssl case timed out (10 min instead of 1m10s, run 47108103058). The branch alone already had 176 to 213 ms (run 46892221636).
- Measured (diag runs on the train, 3 starts each): the kernel's cost grows with the reserved size and sits in `NtCreateUserProcess`, not in the release: both ranges 136 to 153 ms; the low range with the upper one cut to 16 TiB 20 to 28 ms, 1 TiB 1 to 2.5 ms, 64 GiB 0.5 ms; no reservation 0.4 to 0.8 ms; CreateProcess 1 to 4 ms. The lockdown attributes add nothing.
- With only the low range reserved, the kernel puts the PEB, TEB and stack in one 2 MiB block at the lowest free 2 MiB address above it, 0x80000000, next to KUSER_SHARED_DATA (0x7FFE0000), which the guest never gets.

## Decision
- Reserve only [0x200000,0x7FFE0000) (`stubReserve` in `create_windows.go`). The guest-range hole of the memory manager (`holeStart`, `holeEnd` in `aspace_windows.go`) grows from [0x7FFE0000,0x7FFF0000) to [0x7FFE0000,0x80200000), so the guest never maps over the block; recycling checks the same hole.
- `start()` fails the address space if the kernel placed anything else inside the guest range, so a Windows build that places the block elsewhere shows up as a start failure, not as overlapping memory.

## Consequences
- Stub start is back to 4 to 7 ms in every leg (run 47122745280); openssl 1m17s to 1m46s again (run 47122759963).
- The guest loses 2 MiB at 0x80000000 (plus the 64 KiB it already lost at KUSER_SHARED_DATA). A program that maps that exact range with MAP_FIXED gets an error; non-PIE executables load at 0x200000 or 0x400000, far below.
- The block's place depends on the kernel's "lowest free 2 MiB" rule, as ADR 0035's did; the start check above guards it.
