#define _GNU_SOURCE
// CGROUP_SOCK_ADDR programs on a fresh cgroup2 child the process moved into
// (kernel/bpf/cgroup.c __cgroup_bpf_run_filter_sock_addr): INET4_BIND denies
// with EPERM (return 0, or 2: the capability-bypass bit alone does not allow)
// and allows 3; INET4_CONNECT and UDP4_SENDMSG deny with EPERM and rewrite
// user_ip4/user_port, which redirects the connection / datagram to another
// listener on loopback; UDP4_RECVMSG rewrites the source address reported to
// the receiver; INET4_GETSOCKNAME rewrites the reported local port.
// parity-runsc-flags: --ebpf --in-sandbox-cgroup=v2
#include "ebpf_sock.h"

enum { PA = 34501, PB = 34502, PD = 34503, BD = 34504, BF = 34505, BR = 34506, PR = 34507, PN = 34508 };

int main(void) {
  int cg = cg_enter("sa");
  CHECK(cg >= 0, "cgroup");
  if (cg < 0) PARITY_DONE();
  const uint32_t loip = 0x0100007f;  // 127.0.0.1 as a little-endian word of the network-order bytes

  // bind: 0 for BD, 3 for BF (allow + capability-bypass bit), 2 for BR (deny), else 1.
  const struct insn bind4[] = {
      INSN(I_LDX_W, 2, 1, 24, 0), INSN(I_MOV_IMM, 0, 0, 0, 0), INSN(I_JEQ_IMM, 2, 0, 5, htons(BD)),
      INSN(I_MOV_IMM, 0, 0, 0, 3), INSN(I_JEQ_IMM, 2, 0, 3, htons(BF)), INSN(I_MOV_IMM, 0, 0, 0, 2),
      INSN(I_JEQ_IMM, 2, 0, 1, htons(BR)), INSN(I_MOV_IMM, 0, 0, 0, 1), INSN(I_EXIT, 0, 0, 0, 0)};
  // connect and sendmsg: PD is denied; PA becomes 127.0.0.1:PB.
  const struct insn redirect[] = {
      INSN(I_LDX_W, 2, 1, 24, 0), INSN(I_JEQ_IMM, 2, 0, 7, htons(PD)), INSN(I_JNE_IMM, 2, 0, 4, htons(PA)),
      INSN(I_MOV_IMM, 3, 0, 0, htons(PB)), INSN(I_STX_W, 1, 3, 24, 0), INSN(I_MOV_IMM, 3, 0, 0, loip),
      INSN(I_STX_W, 1, 3, 4, 0), INSN(I_MOV_IMM, 0, 0, 0, 1), INSN(I_EXIT, 0, 0, 0, 0),
      INSN(I_MOV_IMM, 0, 0, 0, 0), INSN(I_EXIT, 0, 0, 0, 0)};
  // recvmsg: the reported source becomes 127.0.0.2:PR.
  const struct insn recv4[] = {
      INSN(I_MOV_IMM, 3, 0, 0, htons(PR)), INSN(I_STX_W, 1, 3, 24, 0), INSN(I_MOV_IMM, 3, 0, 0, 0x0200007f),
      INSN(I_STX_W, 1, 3, 4, 0), INSN(I_MOV_IMM, 0, 0, 0, 1), INSN(I_EXIT, 0, 0, 0, 0)};
  // getsockname: the reported port becomes PN.
  const struct insn name4[] = {INSN(I_MOV_IMM, 3, 0, 0, htons(PN)), INSN(I_STX_W, 1, 3, 24, 0),
                               INSN(I_MOV_IMM, 0, 0, 0, 1), INSN(I_EXIT, 0, 0, 0, 0)};
  CHECK(load_attach(cg, PT_CGROUP_SOCK_ADDR, AT_INET4_BIND, bind4, NINSN(bind4), 0) == 0, "bind prog");
  CHECK(load_attach(cg, PT_CGROUP_SOCK_ADDR, AT_INET4_CONNECT, redirect, NINSN(redirect), 0) == 0, "connect prog");
  CHECK(load_attach(cg, PT_CGROUP_SOCK_ADDR, AT_UDP4_SENDMSG, redirect, NINSN(redirect), 0) == 0, "sendmsg prog");
  CHECK(load_attach(cg, PT_CGROUP_SOCK_ADDR, AT_UDP4_RECVMSG, recv4, NINSN(recv4), 0) == 0, "recvmsg prog");
  CHECK(load_attach(cg, PT_CGROUP_SOCK_ADDR, AT_INET4_GETSOCKNAME, name4, NINSN(name4), 0) == 0, "getsockname prog");
  if (parity_failed) PARITY_DONE();

  // bind
  int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a = lo4(BD);
  CHECK_ERRNO(bind(s, (struct sockaddr*)&a, sizeof(a)), EPERM);
  a = lo4(BR);
  CHECK_ERRNO(bind(s, (struct sockaddr*)&a, sizeof(a)), EPERM);
  a = lo4(BF);
  CHECK_OK(bind(s, (struct sockaddr*)&a, sizeof(a)));
  close(s);

  // connect: PA is redirected to the listener on PB, PD is denied.
  int l = socket(AF_INET, SOCK_STREAM, 0);
  a = lo4(PB);
  CHECK_OK(bind(l, (struct sockaddr*)&a, sizeof(a)));
  CHECK_OK(listen(l, 4));
  int c = socket(AF_INET, SOCK_STREAM, 0);
  a = lo4(PA);
  CHECK_OK(connect(c, (struct sockaddr*)&a, sizeof(a)));
  int srv = accept(l, NULL, NULL);
  CHECK(srv >= 0, "the connection reached the listener on PB");
  struct sockaddr_in peer;
  socklen_t pl = sizeof(peer);
  CHECK_OK(getpeername(c, (struct sockaddr*)&peer, &pl));
  CHECK(ntohs(peer.sin_port) == PB && peer.sin_addr.s_addr == htonl(INADDR_LOOPBACK),
        "peer is the rewritten address, port %d", ntohs(peer.sin_port));
  int c2 = socket(AF_INET, SOCK_STREAM, 0);
  a = lo4(PD);
  CHECK_ERRNO(connect(c2, (struct sockaddr*)&a, sizeof(a)), EPERM);

  // sendmsg and recvmsg
  int r = socket(AF_INET, SOCK_DGRAM, 0);
  a = lo4(PB);
  CHECK_OK(bind(r, (struct sockaddr*)&a, sizeof(a)));
  struct timeval tv = {.tv_sec = 3};
  CHECK_OK(setsockopt(r, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)));
  int u = socket(AF_INET, SOCK_DGRAM, 0);
  a = lo4(PA);
  CHECK(sendto(u, "hello", 5, 0, (struct sockaddr*)&a, sizeof(a)) == 5, "sendto PA is redirected");
  char buf[16] = {0};
  struct sockaddr_in from;
  socklen_t fl = sizeof(from);
  ssize_t n = recvfrom(r, buf, sizeof(buf), 0, (struct sockaddr*)&from, &fl);
  CHECK(n == 5 && memcmp(buf, "hello", 5) == 0, "the datagram reached the receiver on PB: %zd", n);
  CHECK(ntohs(from.sin_port) == PR && from.sin_addr.s_addr == htonl(0x7f000002),
        "reported source is the rewritten address: port %d ip %08x", ntohs(from.sin_port),
        ntohl(from.sin_addr.s_addr));
  a = lo4(PD);
  CHECK_ERRNO(sendto(u, "x", 1, 0, (struct sockaddr*)&a, sizeof(a)), EPERM);

  // getsockname
  int g = socket(AF_INET, SOCK_DGRAM, 0);
  a = lo4(0);
  CHECK_OK(bind(g, (struct sockaddr*)&a, sizeof(a)));
  struct sockaddr_in me;
  socklen_t ml = sizeof(me);
  CHECK_OK(getsockname(g, (struct sockaddr*)&me, &ml));
  CHECK(ntohs(me.sin_port) == PN, "getsockname reports the rewritten port: %d", ntohs(me.sin_port));
  PARITY_DONE();
}
