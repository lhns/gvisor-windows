# 0080. eBPF verifier: port the a79543c1 rewrite, judged by an a79543c1 kernel in CI

- Status: Accepted (owner, 2026-12-27)
- Date: 2026-12-27
- Amends: ADR 0079 ("Verifier", its size estimate, the milestone 2 selftest gate)

## Context
- ADR 0079 ports the verifier from Linux a79543c1 but describes the classic design (min/max bounds,
  `is_state_visited`, precision marking). At a79543c1 that design is gone: `struct scalar` with cnum64/cnum32
  circular ranges and congruences, `do_check` as a fixpoint over the CFG with joins, loop peeling and widening
  (`flow.c`, `join.c`, `loops.c`, `cfg.c`, `states.c`), equations (`equation*.c`), precision, diagnostics and a
  failing-path search. `is_state_visited` has 0 occurrences there and 13 at v7.0.
- Size at a79543c1 (C lines): verifier.c 28,157 plus about 25,000 in new files (fixups 4,319, pads 3,846, liveness
  3,033, equation 2,423, diagnostics 2,373, flow 1,871, precision 1,855, equation_join 1,505, cfg 904, states 707,
  loops 675, check_btf 462, const_fold 427, cnum 473, join 281, failing_path 271, keys 73). v7.0's verifier.c is
  26,243 lines and was the classic design.
- The CI runners run 7.0, so a native check on the runner judges with the classic verifier, not the one ported.
- Other eBPF parts (maps, bpffs, syscalls, context tables, helper prototypes, the interpreter) do not depend on the
  verifier's internal design; context checks and helper prototypes are identical at both versions except three
  argument-type names.

## Decision (owner, 2026-12-27)
- **Port the a79543c1 verifier rewrite** (`kernel/bpf/verifier.c` and the files above, `include/linux/bpf_verifier.h`,
  `kernel/bpf/tnum.c`) to Go, limited to what the census programs and the ported selftests exercise. Files that only
  serve the JIT, BTF-typed programs, kfuncs, subprograms, arenas or struct_ops stay out (most of `pads.c`, `fixups.c`'s
  JIT and helper-inlining rewrites, `check_btf.c`), as in ADR 0079's scope. Each Go file names its a79543c1 source.
- **The judge is the same kernel.** A CI job builds Linux at a79543c1 with a BPF-test kernel config, caches the image
  by commit, and boots it under QEMU with KVM on the Linux runner (virtme-ng or an equivalent minimal boot). Inside
  that VM a static loader runs the selftest corpus and the mutation corpus and records each verdict and errno. That
  record is the expected result for the Go verifier. The selftests and their annotations are taken at a79543c1. The
  mutation corpus is relabelled by this judge, not by the runner's 7.0.
- **7.0 stays a second reference for Android only.** The census objects (the image's BPF ELF files at both reported
  versions, 4.19.0 and 6.6.0 program sets) must load on both the runner's 7.0 and the a79543c1 VM, with the same
  verdicts as the Go verifier. A disagreement between the two kernels on a census object is reported, not hidden.
- **Staged build**, each stage gated on the judge's verdicts for its subset of the corpus (known-failures list that
  only shrinks):
  1. decode, CFG construction and checks (`cfg.c`), the scalar domain (`cnum`, tnum, congruences) with unit tests;
  2. the abstract interpreter over the CFG (`flow.c`, `join.c`, `states.c`) without loops, register and stack typing,
     pointer and context/packet/map-value access rules, helper argument checks;
  3. loops: peeling and widening (`loops.c`), the instruction and complexity limits;
  4. equations and precision (`equation*.c`, `precision.c`), liveness, the failing-path search and the remaining
     error classes, until the census programs and the corpus match.
- The interpreter keeps not trusting the verifier for memory safety (ADR 0079); a verifier bug can wrongly accept or
  reject a program, not corrupt the Sentry.

## Consequences
- Size, honestly: ADR 0079's 9,000 to 12,000 lines for the verifier become about 18,000 to 26,000 lines of Go (about
  53,000 C lines in scope files, roughly half of them exercised by the census and selftests), plus the judge job and
  its loader (about 1,000 lines) and the ported tests. The verifier is now the largest part of eBPF and the slowest
  milestone.
- A new CI cost: building a kernel (cached by commit; rebuilt only when the pinned commit changes) and a KVM boot per
  corpus run, on Linux runners only. The judge job runs when the verifier, the corpus or the pinned commit change, not
  on every push.
- Linux keeps changing the rewrite; later fixes are carried over by file, like the binder port. The pinned commit
  moves only deliberately (judge, corpus and port together).
- Android's programs were written for the classic verifier; the census check on both kernels catches a program the
  rewrite treats differently.

## Alternatives considered
- Port v7.0's classic verifier (the proposed version of this ADR): smaller and judged by the runners as they are;
  not chosen by the owner, who wants the current design.
- Judge a79543c1's port with the 7.0 runner: wrong judge; the verdicts of the two designs differ on edge cases.
- Write either design without a source: rejected; nothing is written from memory.
