# 0060. ptrace works over the patched text: the tracer sees and changes the guest's bytes, the platform keeps its patches out of the way

- Status: Accepted (owner, 2026-12-15; proposed by a worker, 2026-12-15; node engine-win-ptrace of podman-portable)
- Date: 2026-12-15
- Changes: winstub's PrepareForPtrace, which refused (`EPERM`, so every PTRACE_TRACEME, ATTACH and SEIZE failed with `EIO`).

## Context
- gdb and strace fail in all three Windows modes: `ptrace: Input/output error`, strace exits 1 after its first line (podman-portable docs/workloads-hard-apps.md). The Linux engine and stock Podman pass.
- The Sentry implements ptrace; a platform only has to make the address space traceable (`PrepareForPtrace`). systrap undoes its syscall patches there. winstub cannot: a syscall instruction that runs on Windows enters the NT kernel.
- What a tracer touches, and how the platform differs from Linux:
  - Reads (PEEKTEXT, /proc/pid/mem) go to the Sentry's memory, which holds the guest's bytes; the patches live in the private copies the stub runs. Already right.
  - Writes (POKETEXT for an int3, and to put the instruction back) reach the Sentry's memory but not the copy that runs, so a breakpoint never fires, or fires again after it was removed.
  - An int3 stops with Windows' rip, on the int3; Linux reports the address after it, and gdb subtracts one.
  - The single-step flag is masked off when the stub restores the flags; a step that is let through would stop inside the stub's restore code, veneers and trap entries, none of which the guest has.
  - Syscall stops are the Sentry's, at the return address the trampoline reports: the guest's address after the syscall (inside a veneer only for the rare window with instructions after the syscall, ADR 0025).

## Decision
- `PrepareForPtrace` succeeds and changes nothing: the patches stay.
- **Writes.** mm hands a write that ignores permissions to executable memory (ptrace, /proc/pid/mem) to an address space that implements `platform.CodeWriteObserver`: with the bytes before and after, then it unmaps those pages from it. The next fetch maps the new bytes, and patches them again.
  - winstub remembers each byte a tracer wrote over the guest's (forgotten when the tracer writes the guest's byte back). When it patches a piece that still holds such a byte, it decodes the guest's byte there, so that the decoder finds the guest's instructions, and no patch covers the tracer's byte: a site whose window would include it gets a smaller window or ud2, a site under it is not patched (the int3 runs first).
  - An int3 the address space did not see written (a breakpoint a fork child inherited) that a tracer replaces is taken for the tracer's: the new byte is the guest's (gdb takes its breakpoints out of a fork child it does not follow).
  - Such a piece is patched in place, not taken from or stored into the text cache, and the address space stops recording its text history.
- **int3.** The stop reports rip after the int3, as Linux.
- **Single step.** TF passes to the stub. A thread resumed with TF reports the first trap at a guest address after a guest instruction ran:
  - traps in the stub's code, trap entries, veneers, the %fs veneer area and the thread pages continue with TF;
  - the trap at the resume address itself, when the stub's restore (or the %fs repair routine) jumped there, is not reported; after a system call it is, as Linux reports the step over a syscall there;
  - a step into the syscall trampoline continues without TF: the Sentry runs the syscall and resumes the thread with TF, and the trap at the return address is the step.
  - The park routine never runs with TF.
  - Native mode: a debug event can drop the thread's %fs base, and a step makes one before every instruction, so an %fs instruction whose base was lost would fault forever (it did: guest `ptrace`, run 49503389823, 125 000 repairs of one instruction). It runs in a step veneer in the thread page instead, without TF: the repair routine's reload of the base, a copy of the instruction, int3; the int3 ends the step at the next instruction. A branch or rip-relative %fs instruction is not copied: it runs without TF, and the step ends at the thread's next stop.

## Consequences
- gdb and strace run in all three modes.
  - Guest `ptrace` (windows-sentry-guests): red 49502117357 (TRACEME `EIO` in every leg; the same binary passes on the Linux runner), green 49504875523 in native, rewrite and rewrite-fxsave.
  - podman-portable workload `debuggers` (debian 12, gdb 13, strace 6.1): red 49499802830 (strace rc 1 after one line, gdb `ptrace: Input/output error`); green 49502458666: `strace -f` across a fork and an exec, gdb run, break, print, bt, three stepi and continue run to a normal exit in all three modes, as on the Linux engine and stock (the stepi count is checked from podman-portable run 49505499912 on).
- Not exact against Linux:
  - A step onto a patched syscall site runs the patch's whole window (the `mov` and the syscall of a `mov $nr,%eax; syscall` site) and stops after it.
  - A thread stopped inside a window whose bytes a tracer then restores resumes inside the jump that replaced them, unless it is at the syscall itself (`restartAt`). gdb stops at its breakpoints, which are at instruction starts; a breakpoint on an instruction inside a window keeps that window unpatched while it is set.
  - A step from a syscall-exit stop reports at once, at the return address, without running an instruction (the platform cannot tell it from a step over the syscall). Upstream gVisor's systrap is off by one the other way there.
  - A step as the first run of a new stub thread (after an exec or a clone) is not trapped: the thread's start does not restore the flags. gdb's `starti` then `stepi` runs on.
  - Debug registers (PEEKUSER/POKEUSER of u_debugreg) are what upstream gVisor gives: reads 0, writes ignored. Hardware watchpoints do not work, as on the Linux engine.
- Cost: none for an untraced process: the hooks run on writes that ignore permissions and on single-step exceptions. A traced process pays a re-patch of the pages for each breakpoint set or removed, and about 20 debug events per single step (the stub's restore code is stepped through: guest `ptrace` made 231 single-step events natively, 452 in the rewrite mode, for its 7 steps and the restores after its breakpoint and syscall stops).
