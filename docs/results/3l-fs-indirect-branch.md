# 3l: calls and jumps through %fs memory in the rewrite modes

Verdict: near `call *%fs:mem` and `jmp *%fs:mem` are now rewritten into veneers in the rewrite modes, and on the debugger path too. Before, the scanner refused them, so they were neither rewritten nor trapped: they ran with a zero %fs base and crashed (opencode, 158 such sites, results 3k). A guest with both forms, and the same calls under 37,000 signals, now passes in rewrite and rewrite-fxsave; it failed before. Checking `opencode --version` needs this branch and engine-exec-enomem (ADR 0035) together.

Node: `platform-fs-indirect-branch`. Branch `fs-indirect-branch`.

## Cause

`rewritableFS` (scan.go) returned false for CALL and JMP, so such an instruction was `clsFSBad`. `patchFS` counts a `clsFSBad` site as unsupported and returns: no veneer, no `ud2`. The bytes stayed as they were. With the base at zero in rewrite mode, `call *%fs:0xffffffffffffca18` read the kernel half and faulted. The tripwire reported it: `FS TRIPWIRE: an %fs instruction at 0x1ce952b ran unrewritten`.

## Fix

- `fsRaw.branch()` accepts `ff /2` (call) and `ff /4` (jmp) with an %fs memory operand, without other prefixes. `rewritableFS` lets these two through; far calls and jumps, ret and xlat stay refused.
- The veneer (`buildFSVeneer`) loads the target through the guest's base and branches with the guest's registers:

  ```
  mov %r1,%gs:save ; mov %gs:fsbase,%r1 ; [lea (%r1,%base),%r1]
  mov [%r1+index*scale+disp],%r1     ; the target
  xchg %r1,%gs:save                  ; r1 back, the slot holds the target
  push ret(%rip)                     ; call only: the guest's return address
  jmp *%gs:save
  ret: .quad address after the call  ; a relocated literal (v.abs)
  ```

  The window ends at the branch (`planWindow`): a call returns to the original bytes after it, and nothing follows a jmp. Instructions before the branch can still be displaced.
- A thread stopped inside such a veneer (`unwind`) is reported at the instruction itself, which runs again from the start. r1 is restored from the save slot up to and including the xchg. After a call's push, rsp is raised by 8 again. The branch has not happened until the final jmp, so this is exact.
- The debugger path (`fsRunInline`, for sites with no window, `WINSTUB_FSUD2=1`) uses the same builder and so handles the branch too.
- ADR 0029, 0030 and 0034 hold. Only the instruction's own bytes, and the displaced instructions before it, are replaced, as for other %fs sites. Nothing changes the text cache's journal: the veneer and its literal are recorded as any veneer is.

## Tests

- `test/guests/fscall.S`: `call *%fs:disp32`, `call *%fs:(%rax)` (3 bytes, in a window), `call *%fs:8(,%rcx,8)`, a call that must keep rbx and r11, and `jmp *%fs:disp32`. The table is in the TLS block, and every callee checks its return address. It runs as `fscall_asm`, and as `fscall_asm_ud2` with every %fs instruction on the debugger path.
- `test/guests/fscall_storm.c`: 600,000 calls through %fs memory, both forms, under a 100 µs interval timer. Each call checks its return address.
- `TestFSBranchVeneer` (windows-platform): the veneer's shape and the return-address literal; a window never extends past the branch.

| run | head | result |
|---|---|---|
| [46881864248](https://github.com/lhns/gvisor-windows/actions/runs/46881864248) | before the fix | `fscall_asm` passes natively; in rewrite and rewrite-fxsave it fails (tripwire at the first `call *%fs:16`, SIGSEGV), the debugger-path case too |
| [46885285296](https://github.com/lhns/gvisor-windows/actions/runs/46885285296) | 8982d0851 | windows-sentry-guests green, all three cases in all three legs; the storm took 37,823 signals in rewrite mode (42 s, the signals' debugger round trips) |
| [46882899190](https://github.com/lhns/gvisor-windows/actions/runs/46882899190) | fe7a7cc95 | windows-platform green |
| [46885309606](https://github.com/lhns/gvisor-windows/actions/runs/46885309606) | 8982d0851 | windows-runsc green |
| [46885337197](https://github.com/lhns/gvisor-windows/actions/runs/46885337197) | 8982d0851 | podman-windows, 3 modes, green |

## Open

- `opencode --version` in rewrite mode: needs ADR 0035's stub creation (branch engine-exec-enomem) to load at all. To be run in the Non-PIE step once both are on one branch.
