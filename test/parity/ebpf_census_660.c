// parity-skip: enable when PROG_LOAD is wired to the verifier (ADR 0079 M2): delete this line.
// parity-mount: test/ebpf-census/elf:/census:ro
// parity-runsc-flags: --ebpf --kernel-release=6.6.0
//
// Census loader at reported 6.6.0 (ADR 0079): the loaders select 63 programs;
// 61 load, the uprobe is rejected with EACCES (context access beyond pt_regs,
// as the native verdict) and fuse/media has no program type (no
// /sys/fs/fuse/bpf_prog_type_fuse). Natively this is the runner's kernel
// judging at 6.6.0's selection; under runsc it is the Sentry's verifier.
#define CENSUS_NO_MAIN
#include "../ebpf-census/loader.c"
#include "parity.h"

int main(void) {
  struct census_result r;
  CHECK(census_run("/census", "6.6.0", stdout, &r) == 0, "census_run");
  CHECK(r.progs_set == 63, "selected programs %d, want 63", r.progs_set);
  CHECK(r.progs_ok == 61, "loaded programs %d, want 61", r.progs_ok);
  CHECK(r.progs_fail == 1 && r.first_fail_errno == EACCES, "failed %d, first errno %d, want 1 and EACCES",
        r.progs_fail, r.first_fail_errno);
  CHECK(strstr(r.first_fail_name, "uprobe_update_device_idle_temp_allowlist") != NULL, "failed program %s",
        r.first_fail_name);
  CHECK(r.progs_notype == 1, "programs without a type %d, want 1", r.progs_notype);
  CHECK(r.maps_fail == 0, "failed maps %d", r.maps_fail);
  CHECK(r.objs_fail_critical == 0, "critical objects failed: %d", r.objs_fail_critical);
  PARITY_DONE();
}
