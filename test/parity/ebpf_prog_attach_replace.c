#define _GNU_SOURCE
// BPF_PROG_ATTACH in the single-attach modes (flags 0, ALLOW_OVERRIDE) onto a
// non-empty slot with the same flags replaces the attached program (netd
// re-attaches its pinned programs after a restart); other flags are EPERM;
// ALLOW_MULTI refuses the same program twice.
// parity-runsc-flags: --ebpf --in-sandbox-cgroup=v2
#include <sys/mount.h>

#include "ebpf.h"

RET_PROG(ret1, 1);

static int cg_open(const char* path) { return open(path, O_RDONLY | O_DIRECTORY); }

static void expect(int cg, uint32_t atype, uint32_t want, uint32_t want_flags, const char* what) {
  uint32_t ids[8] = {0};
  uint32_t cnt = 8, flags = 99;
  long r = prog_query(cg, atype, ids, &cnt, &flags);
  CHECK(r == 0, "%s: query", what);
  CHECK(cnt == 1, "%s: count %u, want 1", what, cnt);
  CHECK(flags == want_flags, "%s: attach_flags %u, want %u", what, flags, want_flags);
  CHECK(ids[0] == want, "%s: id %u, want %u", what, ids[0], want);
  CHECK(ids[1] == 0, "%s: more ids than the count", what);
}

static void replace_case(int cg, uint32_t atype, uint32_t aflags, const char* what) {
  int p1 = load_t(PT_CGROUP_SKB, 0, ret1, NINSN(ret1));
  int p2 = load_t(PT_CGROUP_SKB, 0, ret1, NINSN(ret1));
  CHECK(p1 >= 0 && p2 >= 0, "%s: programs load", what);
  if (p1 < 0 || p2 < 0) return;
  uint32_t id1 = prog_id(p1), id2 = prog_id(p2);
  CHECK_OK(prog_attach(cg, p1, atype, aflags));
  expect(cg, atype, id1, aflags, what);
  // The same program again: replaced by itself.
  CHECK_OK(prog_attach(cg, p1, atype, aflags));
  expect(cg, atype, id1, aflags, what);
  // Another program takes the slot.
  CHECK_OK(prog_attach(cg, p2, atype, aflags));
  expect(cg, atype, id2, aflags, what);
  // Different flags on a non-empty slot.
  uint32_t other = aflags == 0 ? F_ALLOW_OVERRIDE : 0;
  CHECK_ERRNO(prog_attach(cg, p1, atype, other), EPERM);
  CHECK_ERRNO(prog_attach(cg, p1, atype, F_ALLOW_MULTI), EPERM);
  expect(cg, atype, id2, aflags, what);
  close(p1);
  close(p2);
}

int main(void) {
  CHECK_OK(mkdir("/tmp/cg", 0755));
  CHECK_OK(mount("cgroup2", "/tmp/cg", "cgroup2", 0, NULL));
  CHECK_OK(mkdir("/tmp/cg/r1", 0755));
  int c = cg_open("/tmp/cg/r1");
  CHECK(c >= 0, "cgroup fd");
  if (c < 0) PARITY_DONE();

  replace_case(c, AT_INGRESS, 0, "flags 0");
  replace_case(c, AT_EGRESS, F_ALLOW_OVERRIDE, "allow override");

  // ALLOW_MULTI: the same program twice is EINVAL, another one appends.
  int m1 = load_t(PT_CGROUP_SOCK, AT_SOCK_CREATE, ret1, NINSN(ret1));
  int m2 = load_t(PT_CGROUP_SOCK, AT_SOCK_CREATE, ret1, NINSN(ret1));
  CHECK(m1 >= 0 && m2 >= 0, "multi programs load");
  if (m1 >= 0 && m2 >= 0) {
    uint32_t id1 = prog_id(m1), id2 = prog_id(m2);
    CHECK_OK(prog_attach(c, m1, AT_SOCK_CREATE, F_ALLOW_MULTI));
    CHECK_ERRNO(prog_attach(c, m1, AT_SOCK_CREATE, F_ALLOW_MULTI), EINVAL);
    CHECK_OK(prog_attach(c, m2, AT_SOCK_CREATE, F_ALLOW_MULTI));
    uint32_t ids[4] = {0}, cnt = 4, flags = 0;
    CHECK_OK(prog_query(c, AT_SOCK_CREATE, ids, &cnt, &flags));
    CHECK(cnt == 2 && ids[0] == id1 && ids[1] == id2, "multi ids: %u %u %u", cnt, ids[0], ids[1]);
  }
  close(c);
  rmdir("/tmp/cg/r1");
  umount("/tmp/cg");
  PARITY_DONE();
}
