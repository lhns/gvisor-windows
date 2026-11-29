# 0026. Far `%fs` windows through pinned slots

- Status: Accepted
- Date: 2026-11-29
- Refines: ADR 0020 (rewrite mode), the window rules of docs/results/1q-window-resume.md and 1s-veneers.md

## Context
A patched `%fs` window of a library above 4 GiB starts with `jmp *slot` (`ff 24 25` and the slot's 32-bit address, 7 bytes). An instruction of the window that starts under those bytes and can fault without rolling back is not allowed there: a signal handler that returns to its pc with a plain `ret` would run the jump's bytes (1q, 1s). Fedora's Python 3.15 (the Podman engine image) reads its thread state with TLSDESC, `lea x@tlsdesc(%rip),%rax; call *(%rax); mov %fs:(%rax),%rax; mov 0x2a80(%rax),%r9`, or after a `jcc`: nothing before the 4- or 5-byte load can be displaced, and the load after it starts at offset 4 or 5 and faults. 860 of libpython's sites had no window; `python3 -c pass` ran 85,624 `%fs` loads through the debugger, 7.6 s (docs/results/1x-fs-window-sites.md).

## Decision
- Bytes 4 and 5 of the far jump are bytes 1 and 2 of the slot address. For a site with no other window, the planner may put a faulting instruction at offset 4 or 5 under the jump if the slot's address has `0xcc` in that byte: an int3 at that instruction start, which `windowResume` already sends into the veneer, as for the filler.
- Pinned slots live at the top of the big veneer area, `[0x41cc0000, 0x42000000)`, out of the bump allocator's way: 32 slots for both offsets (`0x41cccc00`), 8,160 for offset 5 (the rest of `0x41ccxxxx`), 1,632 for offset 4 (row `0xcc00` of each 64 KiB block above). They are part of the patch state (snapshot, relocation, recycle) like the rest of the area.
- The planner knows which kinds are left: the shortest window of a kind that is left wins, so a site takes a longer window once the kind of its shortest is used up; with none left it goes to the debugger as "pinned slots used up".
- Only when no window without pins exists; the 5-byte jump cannot be pinned (its bytes are the rel32), so near code that has no 5-byte window tries a pinned 7-byte one.
- With it, a `jmp` or `jcc` may end a window: the veneer jumps to its target absolutely (a `jcc` through a stub after the window's end jump; a thread stopped in the stub is reported at the target).

## Consequences
- A thread that faults there is reported at that instruction, as natively; a handler returning there by `ret` traps once into the veneer, through sigreturn or a Sentry resume it goes through `restartAt` as before. Interrupts still wait while a thread would be reported under the jump.
- libpython's sites without a window fall from 860 to 226 (far), libc's from 212 to 103; the first `python3 -c pass` in the engine costs 0.32 s more than `/bin/true` in rewrite mode instead of 8.9 s (0.23 s natively), 530 debugger runs instead of 85,624.
- Pinned slots are 9,824 per address space; a process that needs more sends the rest to the debugger. The bump area for veneer code is 28.75 MiB instead of 32.
- Offsets 3 and 6 are not pinned (byte 0 would need a 4-byte aligned slot, byte 3 is the area's 0x41).
