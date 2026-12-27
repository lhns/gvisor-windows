# 0080. eBPF verifier port source: Linux v7.0, not a79543c1

- Status: Proposed (draft for the owner)
- Date: 2026-12-27
- Amends: ADR 0079 ("Provenance", "Verifier", the milestone 2 selftest gate)

## Context
- ADR 0079 ports everything from Linux a79543c1 "unless a file says otherwise", and describes the verifier it ports:
  `bpf_reg_state` with s64/u64/s32/u32 bounds, `reg_bounds_sync`, `is_state_visited`, liveness and precision marking.
- At a79543c1 that verifier no longer exists. `include/linux/bpf_verifier.h` holds a `struct scalar` (cnum64/cnum32
  circular ranges, congruences, no min/max fields), `do_check` is a fixpoint over the CFG (`flow.c`, `join.c`,
  `loops.c` with peeling and widening), plus equations, failing-path search and other new files: about 26,000 lines
  besides verifier.c's 28,000. `is_state_visited` and `BPF_COMPLEXITY_LIMIT_JMP_SEQ` are gone.
- Linux v7.0 (26,243 lines of verifier.c) is the classic design ADR 0079 describes. It is also the native judge: the
  CI runners run 7.0, so every parity verdict, the census loader case and the native labels of the reject corpus come
  from it.
- The rest of the eBPF code does not depend on this: the 23 helper prototypes and filter.c's `*_is_valid_access` are
  identical in v7.0 and a79543c1 except three argument-type names (`ARG_CONST_SIZE[_OR_ZERO]` became
  `ARG_MEM_SIZE[_OR_ZERO]`); maps, bpffs, syscalls and the interpreter were built from a79543c1 and stay so.

## Decision
- The verifier (`pkg/ebpf/verifier`, `pkg/ebpf/tnum.go`) ports `kernel/bpf/verifier.c`, `include/linux/bpf_verifier.h`
  and `kernel/bpf/tnum.c` at **Linux v7.0**. The context tables and helper prototypes follow v7.0 where it differs.
  Each file names v7.0 in its header, as ADR 0079's provenance rule allows.
- The milestone 2 selftest gate uses the selftests at **v7.0**, so the annotations, the port and the native judge are
  the same kernel. The list in `pkg/ebpf/verifier/testdata/selftests.txt` keeps its feature-based selection; the seven
  listed files that exist only at a79543c1 (verifier_loop_hierarchy, verifier_jumps_ahead, verifier_trip_count,
  verifier_alu_range, verifier_bounds_step, verifier_equations, verifier_ptr_off) drop out because they do not exist at
  v7.0, not by result. The reject-corpus rule (rejects outnumber accepts, native labels) is unchanged.
- Everything else in ADR 0079 stands.

## Consequences
- The verifier's accept/reject matches the kernel the parity cases run on. Android's programs were written against the
  classic verifier (4.19 to 6.x), which is what it will now be checked by.
- Later kernel verifier changes (the a79543c1 rewrite) are not followed. A program that only the rewritten verifier
  accepts would be rejected here; none is known (the census objects load on 7.0).
- Size stays within ADR 0079's estimate (9,000 to 12,000 lines). Porting a79543c1's design instead would roughly
  double it and diverge from the native judge.

## Alternatives considered
- Port a79543c1's verifier: far larger, and its verdicts may differ from the 7.0 runners that judge every case.
- Write the classic bounds logic from the ADR's description without a source: rejected; nothing is written from memory.
