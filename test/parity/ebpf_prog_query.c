#define _GNU_SOURCE
// BPF_PROG_ATTACH of the cgroup program types to a fresh cgroup2 child and
// BPF_PROG_QUERY: exactly the attached ids, count and attach_flags, for
// CGROUP_SKB ingress/egress, CGROUP_SOCK create/release, CGROUP_SOCKOPT
// get/set and CGROUP_SOCK_ADDR, with flags 0, ALLOW_OVERRIDE and
// ALLOW_MULTI; attach type and program mismatches are EINVAL. The programs
// stay attached after their fds are closed. A child cgroup created after the
// attach inherits the programs (effective query); BPF_PROG_DETACH follows
// the flag rules and updates the descendants.
// parity-runsc-flags: --ebpf --in-sandbox-cgroup=v2
#include <sys/mount.h>

#include "ebpf.h"

RET_PROG(ret1, 1);

static int cg_open(const char* path) { return open(path, O_RDONLY | O_DIRECTORY); }

// Queries and checks the attached ids and flags.
static void expect(int cg, uint32_t atype, const uint32_t* want, uint32_t n, uint32_t want_flags, const char* what) {
  uint32_t ids[8] = {0};
  uint32_t cnt = 8, flags = 99;
  long r = prog_query(cg, atype, ids, &cnt, &flags);
  CHECK(r == 0, "%s: query", what);
  CHECK(cnt == n, "%s: count %u, want %u", what, cnt, n);
  CHECK(n == 0 || flags == want_flags, "%s: attach_flags %u, want %u", what, flags, want_flags);
  for (uint32_t i = 0; i < n && i < 8; i++) CHECK(ids[i] == want[i], "%s: id[%u] %u, want %u", what, i, ids[i], want[i]);
  CHECK(ids[n] == 0, "%s: more ids than the count", what);
}

int main(void) {
  CHECK_OK(mkdir("/tmp/cg", 0755));
  CHECK_OK(mount("cgroup2", "/tmp/cg", "cgroup2", 0, NULL));
  CHECK_OK(mkdir("/tmp/cg/q1", 0755));
  CHECK_OK(mkdir("/tmp/cg/q2", 0755));
  int c1 = cg_open("/tmp/cg/q1"), c2 = cg_open("/tmp/cg/q2");
  CHECK(c1 >= 0 && c2 >= 0, "cgroup fds");
  if (c1 < 0 || c2 < 0) PARITY_DONE();

  int skb = load_t(PT_CGROUP_SKB, 0, ret1, NINSN(ret1));
  int skb2 = load_t(PT_CGROUP_SKB, 0, ret1, NINSN(ret1));
  int skb3 = load_t(PT_CGROUP_SKB, 0, ret1, NINSN(ret1));
  int sock_c = load_t(PT_CGROUP_SOCK, AT_SOCK_CREATE, ret1, NINSN(ret1));
  int sock_r = load_t(PT_CGROUP_SOCK, AT_SOCK_RELEASE, ret1, NINSN(ret1));
  int opt_g = load_t(PT_CGROUP_SOCKOPT, AT_GETSOCKOPT, ret1, NINSN(ret1));
  int opt_s = load_t(PT_CGROUP_SOCKOPT, AT_SETSOCKOPT, ret1, NINSN(ret1));
  int addr4 = load_t(PT_CGROUP_SOCK_ADDR, AT_INET4_CONNECT, ret1, NINSN(ret1));
  int addr6 = load_t(PT_CGROUP_SOCK_ADDR, AT_INET6_CONNECT, ret1, NINSN(ret1));
  int addr_u = load_t(PT_CGROUP_SOCK_ADDR, AT_UDP4_SENDMSG, ret1, NINSN(ret1));
  int all[] = {skb, skb2, skb3, sock_c, sock_r, opt_g, opt_s, addr4, addr6, addr_u};
  for (unsigned i = 0; i < sizeof(all) / sizeof(all[0]); i++) CHECK(all[i] >= 0, "program %u loads", i);
  for (unsigned i = 0; i < sizeof(all) / sizeof(all[0]); i++)
    if (all[i] < 0) PARITY_DONE();
  uint32_t id_skb = prog_id(skb), id_skb2 = prog_id(skb2), id_skb3 = prog_id(skb3);
  uint32_t id_sc = prog_id(sock_c), id_sr = prog_id(sock_r), id_og = prog_id(opt_g), id_os = prog_id(opt_s);
  uint32_t id_a4 = prog_id(addr4), id_a6 = prog_id(addr6), id_au = prog_id(addr_u);

  // Nothing attached yet.
  expect(c1, AT_INGRESS, NULL, 0, 0, "empty ingress");

  // CGROUP_SKB: flags 0 for ingress, ALLOW_MULTI twice for egress.
  CHECK_OK(prog_attach(c1, skb, AT_INGRESS, 0));
  CHECK_OK(prog_attach(c1, skb, AT_EGRESS, F_ALLOW_MULTI));
  CHECK_OK(prog_attach(c1, skb2, AT_EGRESS, F_ALLOW_MULTI));
  uint32_t w_in[] = {id_skb}, w_eg[] = {id_skb, id_skb2};
  expect(c1, AT_INGRESS, w_in, 1, 0, "ingress");
  expect(c1, AT_EGRESS, w_eg, 2, F_ALLOW_MULTI, "egress");
  expect(c2, AT_INGRESS, NULL, 0, 0, "the other cgroup");

  // The count rules: no room asks for the count only, too little room is ENOSPC.
  uint32_t ids[4] = {0}, cnt = 0, flags = 0;
  CHECK_OK(prog_query(c1, AT_EGRESS, ids, &cnt, &flags));
  CHECK(cnt == 2 && ids[0] == 0, "count only: %u %u", cnt, ids[0]);
  cnt = 1;
  CHECK_ERRNO(prog_query(c1, AT_EGRESS, ids, &cnt, &flags), ENOSPC);
  CHECK(cnt == 2 && ids[0] == id_skb && ids[1] == 0, "too little room: %u %u %u", cnt, ids[0], ids[1]);

  // ALLOW_OVERRIDE on the other cgroup.
  CHECK_OK(prog_attach(c2, skb3, AT_EGRESS, F_ALLOW_OVERRIDE));
  uint32_t w3[] = {id_skb3};
  expect(c2, AT_EGRESS, w3, 1, F_ALLOW_OVERRIDE, "override egress");

  // CGROUP_SOCK, CGROUP_SOCKOPT, CGROUP_SOCK_ADDR.
  CHECK_OK(prog_attach(c1, sock_c, AT_SOCK_CREATE, 0));
  CHECK_OK(prog_attach(c1, sock_r, AT_SOCK_RELEASE, F_ALLOW_MULTI));
  CHECK_OK(prog_attach(c1, opt_g, AT_GETSOCKOPT, F_ALLOW_MULTI));
  CHECK_OK(prog_attach(c1, opt_s, AT_SETSOCKOPT, 0));
  CHECK_OK(prog_attach(c1, addr4, AT_INET4_CONNECT, F_ALLOW_MULTI));
  CHECK_OK(prog_attach(c1, addr6, AT_INET6_CONNECT, 0));
  CHECK_OK(prog_attach(c1, addr_u, AT_UDP4_SENDMSG, F_ALLOW_MULTI));
  // A program of another expected attach type, or of another type, is refused.
  CHECK_ERRNO(prog_attach(c2, sock_c, AT_SOCK_RELEASE, 0), EINVAL);
  CHECK_ERRNO(prog_attach(c2, addr4, AT_INET6_CONNECT, 0), EINVAL);
  CHECK_ERRNO(prog_attach(c2, opt_g, AT_SETSOCKOPT, 0), EINVAL);
  CHECK_ERRNO(prog_attach(c2, skb, AT_SOCK_CREATE, 0), EINVAL);

  // Closing the program fds does not detach.
  for (unsigned i = 0; i < sizeof(all) / sizeof(all[0]); i++) close(all[i]);
  uint32_t a1[] = {id_sc}, a2[] = {id_sr}, a3[] = {id_og}, a4[] = {id_os};
  uint32_t a5[] = {id_a4}, a6[] = {id_a6}, a7[] = {id_au};
  expect(c1, AT_SOCK_CREATE, a1, 1, 0, "sock create");
  expect(c1, AT_SOCK_RELEASE, a2, 1, F_ALLOW_MULTI, "sock release");
  expect(c1, AT_GETSOCKOPT, a3, 1, F_ALLOW_MULTI, "getsockopt");
  expect(c1, AT_SETSOCKOPT, a4, 1, 0, "setsockopt");
  expect(c1, AT_INET4_CONNECT, a5, 1, F_ALLOW_MULTI, "connect4");
  expect(c1, AT_INET6_CONNECT, a6, 1, 0, "connect6");
  expect(c1, AT_UDP4_SENDMSG, a7, 1, F_ALLOW_MULTI, "udp4 sendmsg");
  expect(c1, AT_INGRESS, w_in, 1, 0, "ingress after the fds closed");
  expect(c1, AT_EGRESS, w_eg, 2, F_ALLOW_MULTI, "egress after the fds closed");

  // A child created after the attach: its own list is empty, its effective
  // list is the inherited one (own programs first, flags reported as 0).
  CHECK_OK(mkdir("/tmp/cg/q1/kid", 0755));
  int kid = cg_open("/tmp/cg/q1/kid");
  CHECK(kid >= 0, "child cgroup fd");
  if (kid >= 0) {
    expect(kid, AT_EGRESS, NULL, 0, 0, "child egress, own list");
    uint32_t ids2[8] = {0}, n2 = 8, f2 = 99;
    CHECK_OK(prog_query_f(kid, AT_EGRESS, QUERY_EFFECTIVE, ids2, &n2, &f2));
    CHECK(n2 == 2 && f2 == 0 && ids2[0] == id_skb && ids2[1] == id_skb2, "child effective egress: n %u flags %u ids %u %u", n2, f2, ids2[0], ids2[1]);
    // ingress was attached with flags 0 to the parent: inherited too.
    n2 = 8;
    CHECK_OK(prog_query_f(kid, AT_INGRESS, QUERY_EFFECTIVE, ids2, &n2, &f2));
    CHECK(n2 == 1 && ids2[0] == id_skb, "child effective ingress: n %u id %u", n2, ids2[0]);
    // The parent's effective list is its own.
    n2 = 8;
    CHECK_OK(prog_query_f(c1, AT_EGRESS, QUERY_EFFECTIVE, ids2, &n2, &f2));
    CHECK(n2 == 2 && f2 == 0, "parent effective egress: n %u flags %u", n2, f2);
    CHECK_ERRNO(prog_query_f(kid, AT_EGRESS, 2, ids2, &n2, &f2), EINVAL);
  }

  // BPF_PROG_DETACH on fresh programs and a fresh pair of cgroups.
  CHECK_OK(mkdir("/tmp/cg/d1", 0755));
  int d1 = cg_open("/tmp/cg/d1");
  CHECK(d1 >= 0, "detach cgroup fd");
  int e1 = load_t(PT_CGROUP_SKB, 0, ret1, NINSN(ret1));
  int e2 = load_t(PT_CGROUP_SKB, 0, ret1, NINSN(ret1));
  int e3 = load_t(PT_CGROUP_SKB, 0, ret1, NINSN(ret1));
  CHECK(e1 >= 0 && e2 >= 0 && e3 >= 0 && d1 >= 0, "detach setup");
  if (e1 >= 0 && e2 >= 0 && e3 >= 0 && d1 >= 0) {
    uint32_t ie1 = prog_id(e1), ie2 = prog_id(e2), ie3 = prog_id(e3);
    // Nothing attached: ENOENT. Bad cgroup fd: EBADF. Flags are not allowed.
    CHECK_ERRNO(prog_detach(d1, e1, AT_EGRESS), ENOENT);
    CHECK_ERRNO(prog_detach(9999, e1, AT_EGRESS), EBADF);
    CHECK_ERRNO(prog_detach(d1, e1, 255), EINVAL);
    // Flag 0 slot: detach with the fd, with no fd, with another program's fd.
    CHECK_OK(prog_attach(d1, e1, AT_EGRESS, 0));
    CHECK_OK(prog_detach(d1, e1, AT_EGRESS));
    expect(d1, AT_EGRESS, NULL, 0, 0, "after detach");
    CHECK_OK(prog_attach(d1, e1, AT_EGRESS, F_ALLOW_OVERRIDE));
    CHECK_OK(prog_detach(d1, 0, AT_EGRESS));
    expect(d1, AT_EGRESS, NULL, 0, 0, "after detach without fd");
    CHECK_OK(prog_attach(d1, e1, AT_EGRESS, 0));
    CHECK_OK(prog_detach(d1, e2, AT_EGRESS));
    expect(d1, AT_EGRESS, NULL, 0, 0, "after detach with another fd");
    // The slot is free again for another flag mode.
    CHECK_OK(prog_attach(d1, e1, AT_EGRESS, F_ALLOW_MULTI));
    CHECK_OK(prog_attach(d1, e2, AT_EGRESS, F_ALLOW_MULTI));
    CHECK_OK(prog_attach(d1, e3, AT_INGRESS, F_ALLOW_MULTI));
    CHECK_OK(mkdir("/tmp/cg/d1/k1", 0755));
    int k1 = cg_open("/tmp/cg/d1/k1");
    // Multi: the program must be given and attached.
    CHECK_ERRNO(prog_detach(d1, 0, AT_EGRESS), EINVAL);
    CHECK_ERRNO(prog_detach(d1, e3, AT_EGRESS), ENOENT);
    CHECK_OK(prog_detach(d1, e1, AT_EGRESS));
    uint32_t w2[] = {ie2};
    expect(d1, AT_EGRESS, w2, 1, F_ALLOW_MULTI, "after multi detach");
    if (k1 >= 0) {
      // The existing child follows.
      uint32_t ids3[8] = {0}, n3 = 8, f3 = 99;
      CHECK_OK(prog_query_f(k1, AT_EGRESS, QUERY_EFFECTIVE, ids3, &n3, &f3));
      CHECK(n3 == 1 && ids3[0] == ie2, "child effective after detach: n %u id %u", n3, ids3[0]);
      n3 = 8;
      CHECK_OK(prog_query_f(k1, AT_INGRESS, QUERY_EFFECTIVE, ids3, &n3, &f3));
      CHECK(n3 == 1 && ids3[0] == ie3, "child effective ingress: n %u", n3);
      close(k1);
    }
    // A program of another type cannot be detached by its fd, and the attach
    // type decides the type: e3 is skb, SOCK_CREATE wants a sock program.
    CHECK_ERRNO(prog_detach(d1, e3, AT_SOCK_CREATE), ENOENT);
    CHECK_OK(prog_detach(d1, e2, AT_EGRESS));
    CHECK_OK(prog_detach(d1, e3, AT_INGRESS));
    expect(d1, AT_EGRESS, NULL, 0, 0, "all detached");
    CHECK_ERRNO(prog_detach(d1, e2, AT_EGRESS), ENOENT);
  }
  if (d1 >= 0) close(d1);
  if (e1 >= 0) close(e1);
  if (e2 >= 0) close(e2);
  if (e3 >= 0) close(e3);
  rmdir("/tmp/cg/d1/k1");
  rmdir("/tmp/cg/d1");

  close(c1);
  close(c2);
  if (kid >= 0) close(kid);
  rmdir("/tmp/cg/q1/kid");
  rmdir("/tmp/cg/q1");
  rmdir("/tmp/cg/q2");
  umount("/tmp/cg");
  PARITY_DONE();
}
