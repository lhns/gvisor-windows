#define _GNU_SOURCE
// CGROUP_SKB ingress/egress hooks (ADR 0079 M3): a counting program keyed by
// bpf_get_socket_uid, attached to a cgroup2 with a child cgroup created after
// the attach, sees the loopback traffic of the processes in the child:
//  - UDP: exact packet and byte counts (skb->len covers the IP packet: 20 +
//    8 + payload), egress under the sender's uid, ingress under the
//    receiver's;
//  - TCP: counts within Linux's own spread (handshake, ACKs, FIN are packets
//    too; the exact number depends on delayed ACK timing);
//  - get_socket_uid follows fchown on the socket, skb->mark is the socket's
//    SO_MARK and bpf_get_socket_cookie equals SO_COOKIE.
// parity-runsc-flags: --ebpf --in-sandbox-cgroup=v2
#include "ebpf_skb.h"

#ifndef SO_COOKIE
#define SO_COOKIE 57
#endif

#define PAYLOAD 100
#define PKT_BYTES (20 + 8 + PAYLOAD)

static int cookie_pipe[2];

// Root phase: S is chowned to 1500 and marked, then sends 3 datagrams to R.
static int root_phase(void) {
  // A socket's cgroup is its creator's at creation: move first.
  if (cg_join("p/kid") < 0) return 11;
  int r = udp_bound(), s = socket(AF_INET, SOCK_DGRAM, 0);
  if (r < 0 || s < 0) return 10;
  if (fchown(s, 1500, -1) < 0) return 12;
  int mark = 0x5a5a;
  if (setsockopt(s, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) < 0) return 13;
  uint64_t ck = 0;
  socklen_t l = sizeof(ck);
  if (getsockopt(s, SOL_SOCKET, SO_COOKIE, &ck, &l) < 0) return 14;
  if (write(cookie_pipe[1], &ck, sizeof(ck)) != sizeof(ck)) return 15;
  struct sockaddr_in to = lo_addr(r);
  char buf[PAYLOAD];
  memset(buf, 'a', sizeof(buf));
  for (int i = 0; i < 3; i++)
    if (sendto(s, buf, sizeof(buf), 0, (struct sockaddr*)&to, sizeof(to)) != sizeof(buf)) return 16;
  for (int i = 0; i < 3; i++)
    if (!wait_fd(r, POLLIN, 2000) || recv(r, buf, sizeof(buf), 0) != sizeof(buf)) return 17;
  return 0;
}

// UDP as uid 1234: 5 datagrams.
static int udp_phase(void) {
  if (cg_join("p/kid") < 0) return 20;
  if (setresgid(1234, 1234, 1234) < 0 || setresuid(1234, 1234, 1234) < 0) return 21;
  int r = udp_bound(), s = socket(AF_INET, SOCK_DGRAM, 0);
  if (r < 0 || s < 0) return 22;
  struct sockaddr_in to = lo_addr(r);
  char buf[PAYLOAD];
  memset(buf, 'b', sizeof(buf));
  for (int i = 0; i < 5; i++)
    if (sendto(s, buf, sizeof(buf), 0, (struct sockaddr*)&to, sizeof(to)) != sizeof(buf)) return 23;
  for (int i = 0; i < 5; i++)
    if (!wait_fd(r, POLLIN, 2000) || recv(r, buf, sizeof(buf), 0) != sizeof(buf)) return 24;
  return 0;
}

#define TCP_BYTES 1000

// TCP as uid 1235: connect, send TCP_BYTES, read them back, close.
static int tcp_phase(void) {
  if (cg_join("p/kid") < 0) return 30;
  if (setresgid(1235, 1235, 1235) < 0 || setresuid(1235, 1235, 1235) < 0) return 31;
  int l = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (l < 0 || bind(l, (struct sockaddr*)&sa, sizeof(sa)) < 0 || listen(l, 1) < 0) return 32;
  sa = lo_addr(l);
  int c = socket(AF_INET, SOCK_STREAM, 0);
  if (c < 0 || connect(c, (struct sockaddr*)&sa, sizeof(sa)) < 0) return 33;
  int a = accept(l, NULL, NULL);
  if (a < 0) return 34;
  char buf[TCP_BYTES];
  memset(buf, 'c', sizeof(buf));
  if (write(c, buf, sizeof(buf)) != sizeof(buf)) return 35;
  size_t got = 0;
  while (got < sizeof(buf)) {
    if (!wait_fd(a, POLLIN, 2000)) return 36;
    ssize_t n = read(a, buf, sizeof(buf) - got);
    if (n <= 0) return 37;
    got += n;
  }
  close(a);
  close(c);
  close(l);
  return 0;
}

int main(void) {
  CHECK_OK(cg_mount());
  int parent = cg_make("p");
  CHECK(parent >= 0, "cgroup p");
  if (parent < 0) PARITY_DONE();

  uint32_t uids[] = {0, 1234, 1235, 1500};
  int em = cnt_map(uids, 4), im = cnt_map(uids, 4);
  CHECK(em >= 0 && im >= 0, "maps");
  int ep = cnt_prog(em), ip = cnt_prog(im);
  CHECK(ep >= 0 && ip >= 0, "counting programs load");
  if (em < 0 || im < 0 || ep < 0 || ip < 0) PARITY_DONE();
  CHECK_OK(prog_attach(parent, ep, AT_EGRESS, 0));
  CHECK_OK(prog_attach(parent, ip, AT_INGRESS, 0));
  // The child cgroup is created after the attach and inherits the programs.
  int kid = cg_make("p/kid");
  CHECK(kid >= 0, "cgroup p/kid");
  if (kid < 0) PARITY_DONE();
  CHECK_OK(pipe(cookie_pipe));

  CHECK(in_child(root_phase) == 0, "root phase");
  CHECK(in_child(udp_phase) == 0, "udp phase");
  CHECK(in_child(tcp_phase) == 0, "tcp phase");

  uint64_t ck = 0;
  CHECK(read(cookie_pipe[0], &ck, sizeof(ck)) == sizeof(ck) && ck != 0, "cookie from the child");

  // get_socket_uid after fchown: the sender is uid 1500, the receiver (never
  // chowned) is uid 0. skb->mark and the cookie are the sender socket's.
  struct cnt e = cnt_get(em, 1500), i0 = cnt_get(im, 0);
  CHECK(e.pkts == 3 && e.bytes == 3 * PKT_BYTES, "egress uid 1500: %llu pkts %llu bytes", (unsigned long long)e.pkts, (unsigned long long)e.bytes);
  CHECK(e.mark == 0x5a5a, "skb->mark %x", e.mark);
  CHECK(e.cookie == ck, "bpf_get_socket_cookie %llu, SO_COOKIE %llu", (unsigned long long)e.cookie, (unsigned long long)ck);
  CHECK(i0.pkts == 3 && i0.bytes == 3 * PKT_BYTES, "ingress uid 0: %llu pkts %llu bytes", (unsigned long long)i0.pkts, (unsigned long long)i0.bytes);
  CHECK(cnt_get(em, 0).pkts == 0, "nothing is sent as uid 0");
  CHECK(cnt_get(im, 1500).pkts == 0, "nothing is received as uid 1500");

  // UDP, exact.
  struct cnt eu = cnt_get(em, 1234), iu = cnt_get(im, 1234);
  CHECK(eu.pkts == 5 && eu.bytes == 5 * PKT_BYTES, "udp egress uid 1234: %llu pkts %llu bytes", (unsigned long long)eu.pkts, (unsigned long long)eu.bytes);
  CHECK(iu.pkts == 5 && iu.bytes == 5 * PKT_BYTES, "udp ingress uid 1234: %llu pkts %llu bytes", (unsigned long long)iu.pkts, (unsigned long long)iu.bytes);
  CHECK(eu.mark == 0, "unmarked socket, mark %x", eu.mark);

  // TCP, within the spread: SYN, SYN-ACK, ACK, the data segment, its ACK, at
  // most a handful of FIN/ACK/window updates; every segment is at least 40
  // bytes of headers and the payload is counted once.
  struct cnt et = cnt_get(em, 1235), it = cnt_get(im, 1235);
  printf("tcp egress %llu pkts %llu bytes, ingress %llu pkts %llu bytes\n", (unsigned long long)et.pkts, (unsigned long long)et.bytes, (unsigned long long)it.pkts, (unsigned long long)it.bytes);
  CHECK(et.pkts >= 5 && et.pkts <= 20, "tcp egress pkts %llu", (unsigned long long)et.pkts);
  CHECK(et.bytes >= TCP_BYTES + 5 * 40 && et.bytes <= TCP_BYTES + 20 * 80, "tcp egress bytes %llu", (unsigned long long)et.bytes);
  CHECK(it.pkts >= 4 && it.pkts <= et.pkts, "tcp ingress pkts %llu", (unsigned long long)it.pkts);
  CHECK(it.bytes >= TCP_BYTES + 4 * 40 && it.bytes <= et.bytes, "tcp ingress bytes %llu", (unsigned long long)it.bytes);
  PARITY_DONE();
}
