#define _GNU_SOURCE
// The eBPF hooks work when runsc gets no network setup args (the Windows
// engine; on Linux --network=windows-nat builds its stack inside the sandbox
// the same way, with a loopback; --network=none still sends args): a CGROUP_SKB egress counter sees loopback UDP, a
// SO_ATTACH_BPF socket filter filters a loopback UDP socket, and SO_DETACH_BPF
// restores delivery.
// parity-runsc-flags: --ebpf --in-sandbox-cgroup=v2 --network=windows-nat
// parity-docker-flags: --network none
#include "ebpf_skb.h"

#ifndef SO_ATTACH_BPF
#define SO_ATTACH_BPF 50
#endif
#ifndef SO_DETACH_BPF
#define SO_DETACH_BPF SO_DETACH_FILTER
#endif

#define PAYLOAD 100
#define PKT_BYTES (20 + 8 + PAYLOAD)

static int count_phase(void) {
  if (cg_join("p/kid") < 0) return 11;
  int r = udp_bound(), s = socket(AF_INET, SOCK_DGRAM, 0);
  if (r < 0 || s < 0) return 10;
  struct sockaddr_in to = lo_addr(r);
  char buf[PAYLOAD];
  memset(buf, 'a', sizeof(buf));
  for (int i = 0; i < 3; i++)
    if (sendto(s, buf, sizeof(buf), 0, (struct sockaddr*)&to, sizeof(to)) != sizeof(buf)) return 12;
  for (int i = 0; i < 3; i++)
    if (!wait_fd(r, POLLIN, 2000) || recv(r, buf, sizeof(buf), 0) != sizeof(buf)) return 13;
  return 0;
}

// Returns ret if the payload's first byte (offset 8) is c, else 0.
static int byte_filter(int c, int ret) {
  struct insn p[] = {
      INSN(I_MOV_REG, 6, 1, 0, 0),
      INSN(0x30, 0, 0, 0, 8),
      INSN(0x55, 0, 0, 2, c),
      INSN(I_MOV_IMM, 0, 0, 0, ret),
      INSN(I_EXIT, 0, 0, 0, 0),
      INSN(I_MOV_IMM, 0, 0, 0, 0),
      INSN(I_EXIT, 0, 0, 0, 0),
  };
  return load_t(PT_SOCKET_FILTER, 0, p, NINSN(p));
}

static int get(int s, char* buf, int cap) {
  if (!wait_fd(s, POLLIN, 2000)) return -1;
  return (int)recv(s, buf, cap, 0);
}

int main(void) {
  CHECK_OK(cg_mount());
  int parent = cg_make("p");
  CHECK(parent >= 0, "cgroup p");
  if (parent < 0) PARITY_DONE();
  uint32_t uids[] = {0};
  int em = cnt_map(uids, 1);
  int ep = em >= 0 ? cnt_prog(em) : -1;
  CHECK(ep >= 0, "counting program loads");
  if (ep < 0) PARITY_DONE();
  CHECK_OK(prog_attach(parent, ep, AT_EGRESS, 0));
  CHECK(cg_make("p/kid") >= 0, "cgroup p/kid");
  CHECK(in_child(count_phase) == 0, "send phase");
  struct cnt e = cnt_get(em, 0);
  CHECK(e.pkts == 3 && e.bytes == 3 * PKT_BYTES, "egress: %llu pkts %llu bytes", (unsigned long long)e.pkts, (unsigned long long)e.bytes);

  int rx = udp_bound(), tx = socket(AF_INET, SOCK_DGRAM, 0);
  CHECK(rx >= 0 && tx >= 0, "sockets");
  struct sockaddr_in dst = lo_addr(rx);
  char buf[64];
  int keep = byte_filter('k', 0xffff);
  CHECK(keep >= 0, "load filter");
  CHECK_OK(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &keep, sizeof(keep)));
  sendto(tx, "drop1", 5, 0, (struct sockaddr*)&dst, sizeof(dst));
  sendto(tx, "kept1", 5, 0, (struct sockaddr*)&dst, sizeof(dst));
  CHECK(get(rx, buf, sizeof(buf)) == 5 && !memcmp(buf, "kept1", 5), "kept1 delivered");
  CHECK(!wait_fd(rx, POLLIN, 200), "drop1 was filtered");
  CHECK_OK(setsockopt(rx, SOL_SOCKET, SO_DETACH_BPF, &keep, sizeof(keep)));
  sendto(tx, "drop2", 5, 0, (struct sockaddr*)&dst, sizeof(dst));
  CHECK(get(rx, buf, sizeof(buf)) == 5 && !memcmp(buf, "drop2", 5), "delivered after detach");
  PARITY_DONE();
}
