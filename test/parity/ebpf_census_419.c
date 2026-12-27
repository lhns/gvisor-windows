// parity-skip: enable when PROG_LOAD is wired to the verifier (ADR 0079 M2): delete this line.
// parity-mount: test/ebpf-census/elf:/census:ro
// parity-runsc-flags: --ebpf
//
// Census loader at reported 4.19.0 (ADR 0079): Android 15's loaders select 42
// programs from the image's BPF objects. 32 load; the 9 uprobes fail with
// EBADF, as on any kernel (their maps need 5.8, so the loader skips them and
// the relocated map fd is -1); fuse/media has no program type. The loader
// (test/ebpf-census/loader.c) prints one line per program and map; the
// harness compares only pass/fail, so each side checks the same counts.
#define CENSUS_NO_MAIN
#include "../ebpf-census/loader.c"
#include "parity.h"

int main(void) {
  struct census_result r;
  CHECK(census_run("/census", "4.19.0", stdout, &r) == 0, "census_run");
  CHECK(r.progs_set == 42, "selected programs %d, want 42", r.progs_set);
  CHECK(r.progs_ok == 32, "loaded programs %d, want 32", r.progs_ok);
  CHECK(r.progs_fail == 9 && r.progs_fail_ebadf == 9, "failed %d, with EBADF %d, want 9 and 9", r.progs_fail,
        r.progs_fail_ebadf);
  CHECK(r.progs_notype == 1, "programs without a type %d, want 1", r.progs_notype);
  CHECK(r.maps_fail == 0, "failed maps %d", r.maps_fail);
  CHECK(r.objs_fail_critical == 0, "critical objects failed: %d", r.objs_fail_critical);
  PARITY_DONE();
}
