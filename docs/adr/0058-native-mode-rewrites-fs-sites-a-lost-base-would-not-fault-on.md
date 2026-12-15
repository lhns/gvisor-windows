# 0058. Native mode rewrites the %fs sites a lost base would not fault on

- Status: Proposed (node platform-native-fs-base-lost-silent; awaiting the owner's merge)
- Date: 2026-12-14
- Amends: ADR 0020 (native mode no longer leaves every %fs instruction as it is)

## Context
- In native mode the guest's %fs base lives only in the CPU (the stub's `wrfsbase`). Windows drops it to 0 on plain context switches, not only at debug events: TestFSBaseLostSilent counts 500 to 6500 lost-base reads per 5 s with 4 busy guest threads and no debug event at all (windows-platform 49333299838, 49336548500). The lost value was always 0, never another thread's base.
- A lost-base access goes to its bare operand. It is repaired only if that faults (repairFS). When the bare operand is mapped, the guest silently reads or writes the wrong memory. preRepairOthers (results 3r) reloads bases at debug events but cannot see a context switch, so no restore-on-resume scheme closes this.
- Rewrite mode (ADR 0020) never depends on the CPU base, but it rewrites every site, which costs native's speed (java -version 1.4 to 1.8x of native in the release runs) and breaks translated processes (ADR 0049).

## Decision
- Native mode keeps the CPU base and also keeps the base in TebFS (the stub writes both on every return).
- An %fs site stays native only if a zero base provably faults: no base or index register, not rip-relative, and a displacement below 64 KiB or negative (kernel half). Nothing is ever mapped there, so a lost base faults and repairFS reloads it. This is the common case (the stack protector's `%fs:0x28`, glibc's `%fs:0x10`, Go's `%fs:-8`).
- Also kept native: the linker's relaxed initial-exec form, `mov $imm32,%reg` directly followed by `%fs:disp(%reg)` (reg its only address register) with imm32+disp below 64 KiB or negative: the decoder knows the bare address.
- Also kept native: glibc's initial-exec form through the GOT, `mov x@gottpoff(%rip),%reg` directly followed by `%fs:disp(%reg)` (reg its only address register, |disp| below 32 KiB), when the rip-relative target is a GOT slot that carries an `R_X86_64_TPOFF64` relocation in the ELF's `DT_RELA` table (elfdata.TLSSlots; the Sentry passes the slots to the platform, the text cache key includes them). Static TLS offsets are negative (x86-64 TLS variant II), so slot value + disp is in the kernel half and a lost base faults: a decoded proof, not an ABI assumption. Any doubt in the ELF (several segment deltas, odd tags, another relocation on the slot, too many entries) yields no slots. Residual assumption: the guest does not rewrite its GOT slot (RELRO in practice). The same branch-target assumption as above applies.
- Assumption: control reaches such a pair only through its first instruction. The scan sees direct branches; the %fs instruction of a kept pair must not be one's target. An indirect jump straight to it (none in compiled code) would reach it with an unknown register.
- Every other site (register operands, such as initial-exec TLS `%fs:(%reg)`, and large displacements) is rewritten into the rewrite-mode veneer, which adds TebFS and never reads the CPU base.
- A rewritten site with no window because its neighbours are branch targets (the hot site of glibc's parser loop, 85 % of an engine's debugger runs) uses the padding before it when that padding is a nop of at least the jump's length right after an unconditional jmp or a ret: the jump to the veneer goes in the nop, and the %fs instruction becomes a 2-byte jmp back into it. Sound because the veneer runs the nop and the %fs instruction and continues after them, which is exactly what running the padding and the instruction does: a branch to the instruction, a branch to the padding, a resume at either, all end up there; nothing falls into the padding, and no instruction starts inside it. Both modes use it (it only replaces a debugger run).
- `WINSTUB_FSVENEERS=0` restores the old native behaviour (diagnostics only).

## Consequences
- A lost base can no longer reach mapped memory through a patched text site. TestFSBaseLostSilent runs three forms (`%fs:(%rdx)`, `%fs:0x3000000`, `%fs:0x28`) in all modes and requires zero silent misses.
- Residual, as in rewrite mode (where these run with base 0 every time): %fs instructions the patcher never rewrites run natively, i.e. JIT/rwx memory, lazy anonymous text (ADR 0053), data-like gaps outside the FDEs (ADR 0042), encodings the rewriter cannot take apart (clsFSBad) and translated processes (ADR 0049).
- Native mode now reserves the %fs veneer area (FSBig) in the guest range, as rewrite mode does, and patches pages with register-form %fs sites.
- Speed and memory: see the speed-gate run of the merge.
