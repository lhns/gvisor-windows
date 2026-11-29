# 1x: `%fs` sites without a patch window

Verdict: the 1,293 `%fs` sites of Fedora's Python 3.15 with no window were TLSDESC and `jcc` neighbours that cannot be displaced and a dereference of the loaded pointer under the far jump; jumping through slots whose address puts an int3 under the jump (ADR 0026) and letting a `jmp`/`jcc` end a window brings the first `python3 -c pass` in the engine from 8.7 to 8.9 s more than `/bin/true` to 0.32 s (rewrite) and 0.46 s (rewrite-fxsave), against 0.23 s natively, with 530 debugger runs instead of 85,624.

Node: `platform-windows-fs-no-window-sites`. Branch `scan-speed`. ADR 0026.

## Cause

Measured with `tools/windows/fsscan -none` (new: every site without a window, with its neighbours' class and flags) over the binaries of `quay.io/podman/stable:v6.2.0`, the engine image (job "The Podman engine image (Fedora)" of `windows-fsscan`), and with a new log line under `GVISOR_PROFSTATS`: a `%fs` site that the debugger runs for the 500th time prints its address, page offset and the bytes around it (`fsrewrite_windows.go`; `startup-run.ps1` keeps those lines).

- libpython3.15 has 860 sites without a 7-byte window (libc 212). 571 of them follow a 2-byte `call`: the TLSDESC sequence `lea x@tlsdesc(%rip),%rax; call *(%rax); mov %fs:(%rax),%reg`, which Fedora's toolchain now emits for `_Py_tss_tstate`. Most others follow a `jcc`.
- Nothing before the 4- or 5-byte load can be displaced (a call or a branch), so the window starts at the load. The next instruction, `mov 0x2a80(%rax),%r9` and the like, dereferences what the load wrote: it starts at offset 4 or 5, under the 7-byte `jmp *slot`, can fault and does not roll back (1s). The planner keeps such instructions out from under the jump, because a handler returning to their pc with a plain `ret` would run the jump's bytes.
- All 29 sites the debugger ran 500 times or more in `python3 -c pass` (run 46207643131) are of these shapes: 27 load-then-dereference, 2 load-then-branch (`jne`, `leave; jmp`).
- Loading libraries near the veneers (5-byte jump, tried in 1s) would not help: the dereference still starts under the jump (libpython near-N 714 against far-N 860).

## Fix

- **Pinned slots** (ADR 0026, `fsrewrite_windows.go`, `scan.go`): the far jump is `ff 24 25` followed by the slot's address, so window offsets 4 and 5 hold bytes 1 and 2 of that address. A slot at an address with `0xcc` there puts an int3 where the inner instruction starts, which `windowResume` already handles as it does the filler. `planFSPinned` allows a faulting instruction at offset 4 or 5 when no window without pins exists, and says which offsets need it. Slots are allocated per address space from `[0x41cc0000, 0x42000000)` (both offsets 32, offset 5 8,160, offset 4 1,632), apart from the veneer code. They are part of the patch state (snapshot, relocation, recycle) and are committed page by page. Near code without a 5-byte window now tries a 7-byte one (it used to stop). The planner takes the shortest window whose kind of slot is left; with none left the site goes to the debugger as `pinned slots used up`. A slot taken for a veneer whose code allocation fails is given back.
- **A branch may end a window** (`scan.go`): `jmp` and `jcc` with rel8/rel32 (no prefix but hints and bnd) are a new class, allowed only as the last displaced instruction and never faulting. In the veneer a `jmp` becomes `jmp *0(%rip)` to its target. A `jcc` jumps over the window's own end jump to a stub that jumps to the target. A thread stopped in that stub is reported at the target (`unwind`). Both targets are recorded for relocation.
- `fsscan` counts the sites only a pinned window reaches (`near-P`, `far-P`). `TestScanFS` expects them and the window that a jump now ends. `TestPinAddr` checks the slot addresses. `TestFSVeneerBranch` checks the branch encodings and `TestFSBranchWindow` runs `jne` (taken, not taken) and `jmp` windows near and far. `TestTextRelocate` has a pinned and a jcc window in each piece. Review follow-ups: `TestPlanPinnedAvail` (a used-up kind leads to a longer window of another), `TestFSPinnedExhausted` (all offset-4 slots taken: the site goes to the debugger and runs right), `TestFSPinnedReplacesCached` (a cached veneer of the window without a pinned slot is not reused), `TestFSInterruptPinnedAndBranch` (interrupts over a pinned and a jcc window, far: never reported under a jump), and `splitFSAt` decoded from 1 in the differential test. `TestFSFaultUnderJump`'s two cases without rollback now run through a pinned window in rewrite mode, including the handler's plain `ret`.

## Numbers

Sites without a window, `fsscan` (static; before run 46207640726, after run 46210291839):

| binary | far-N before | far-N after (far-P) | near-N before | near-N after (near-P) |
|---|---|---|---|---|
| Fedora libpython3.15.so.1.0 | 860 | 226 (608) | 714 | 207 (494) |
| Fedora libc.so.6 | 212 | 103 (54) | 117 | 56 (22) |
| Ubuntu netavark | 959 | 579 (252) | 87 | 25 (61) |
| Ubuntu aardvark-dns | 283 | 131 (102) | 81 | 31 (48) |
| Ubuntu busybox | 83 | 27 (31) | 42 | 8 (15) |

Start-up split (`windows-profile jobs=startup`, medians of 3, one runner per run). The first exec of `python3 -c pass` is the one-shot `python3` minus the one-shot `/bin/true`:

| run, CPU | native | rewrite | rewrite-fxsave | `%fs` debugger runs (python3 life, rewrite) | syscall resume-to-return, rewrite / native |
|---|---|---|---|---|---|
| 46206017462 (1w, before), EPYC 9V74 | +0.58 s | +8.88 s | +8.70 s | 85,624 at 1,293 sites | 7,601 / 24 ms |
| 46209424058, pinned slots only, EPYC 7763 | +0.48 s | +1.86 s | +1.29 s | 3,907 at 570 sites (723 pinned) | 561 / 26 ms |
| 46210123416, pinned slots and branches, EPYC 9V74 | +0.23 s | +0.32 s | +0.46 s | 530 at 440 sites (717 pinned) | 71 / 18 ms |

The counters are those of the last one-shot life with one `python3 -c pass` (as in 1w). No site reached 500 debugger runs, against 29 before. Engine start until the API answers (rewrite): 4.12 s before, 3.94 s after. The engine's own programs had no hot debugger sites before either.

## Checks

| check | result |
|---|---|
| windows-platform, all legs (TestFSFaultUnderJump, which now asserts the pinned path, TestFSBranchWindow, TestPinAddr, TestTextRelocate with a pinned and a jcc window per piece, TestFSDifferential, TestFSRealWindows) | green: run 46209429425 (pinned slots), 46210321822 (with branches); with the new tests listed in the workflow: run 46212832099 |
| windows-fsscan (scan tests on Linux, counts) | green, run 46210291839 |
| gates on the final code (ff26e850b): windows-platform, windows-runsc, windows-sentry-guests, podman-windows native/rewrite/rewrite-fxsave runs=2 | green: runs 46211334347, 46211336485, 46211338695, 46211345965 |

## Open

- 440 sites of a python3 process still go to the debugger, none of them hot. Most remaining libpython shapes have a `call` right after the load (`mov %fs:(%rax),%rdi; call PyErr_...`, cold paths). Displacing calls would put veneer addresses on the guest stack, so it is not done.
- Offsets 3 and 6 cannot be pinned. An `%fs` instruction of 3 bytes (`mov %fs:(%rax),%eax`) with a faulting successor still has no window.
- Interrupts still wait while a thread would be reported under the jump, also at pinned offsets (`inJump`), where they could now be let through; safe as it is, left so.
