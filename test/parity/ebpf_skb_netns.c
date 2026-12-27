#define _GNU_SOURCE
// Cgroup programs apply in every network namespace (the cgroup decides): a
// process in the cgroup that unshares its network namespace and brings its
// own loopback up is counted by the cgroup's skb programs as in the first
// namespace.
// parity-runsc-flags: --ebpf --in-sandbox-cgroup=v2
#include "ebpf_skb.h"

#define PAYLOAD 64
#define PKT_BYTES (20 + 8 + PAYLOAD)

static int in_new_netns(void) {
  if (cg_join("n") < 0) return 10;
  if (unshare(CLONE_NEWNET) < 0) return 11;
  int c = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq ifr;
  memset(&ifr, 0, sizeof(ifr));
  strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);
  if (ioctl(c, SIOCGIFFLAGS, &ifr) < 0) return 12;
  ifr.ifr_flags |= IFF_UP;
  if (ioctl(c, SIOCSIFFLAGS, &ifr) < 0) return 13;
  close(c);
  int r = udp_bound(), s = socket(AF_INET, SOCK_DGRAM, 0);
  if (r < 0 || s < 0) return 14;
  struct sockaddr_in to = lo_addr(r);
  char buf[PAYLOAD];
  memset(buf, 'n', sizeof(buf));
  for (int i = 0; i < 4; i++)
    if (sendto(s, buf, sizeof(buf), 0, (struct sockaddr*)&to, sizeof(to)) != sizeof(buf)) return 15;
  for (int i = 0; i < 4; i++)
    if (!wait_fd(r, POLLIN, 2000) || recv(r, buf, sizeof(buf), 0) != sizeof(buf)) return 16;
  return 0;
}

int main(void) {
  CHECK_OK(cg_mount());
  int cg = cg_make("n");
  CHECK(cg >= 0, "cgroup n");
  if (cg < 0) PARITY_DONE();
  uint32_t uids[] = {0};
  int em = cnt_map(uids, 1), im = cnt_map(uids, 1);
  int ep = cnt_prog(em), ip = cnt_prog(im);
  CHECK(em >= 0 && im >= 0 && ep >= 0 && ip >= 0, "programs load");
  if (ep < 0 || ip < 0) PARITY_DONE();
  CHECK_OK(prog_attach(cg, ep, AT_EGRESS, 0));
  CHECK_OK(prog_attach(cg, ip, AT_INGRESS, 0));
  int r = in_child(in_new_netns);
  if (r == 11) SKIP("unshare(CLONE_NEWNET) is not allowed here");
  CHECK(r == 0, "traffic in the new network namespace: %d", r);
  struct cnt e = cnt_get(em, 0), i = cnt_get(im, 0);
  CHECK(e.pkts == 4 && e.bytes == 4 * PKT_BYTES, "egress: %llu pkts %llu bytes", (unsigned long long)e.pkts, (unsigned long long)e.bytes);
  CHECK(i.pkts == 4 && i.bytes == 4 * PKT_BYTES, "ingress: %llu pkts %llu bytes", (unsigned long long)i.pkts, (unsigned long long)i.bytes);
  PARITY_DONE();
}
