#define _GNU_SOURCE
// Raw and ICMP datagram (ping) sockets are full sockets on Linux: cgroup skb
// egress sees what they send (ip_local_out -> ip_finish_output) and ingress
// what is delivered to them (sock_queue_rcv_skb -> sk_filter_trim_cap). The
// native run is the probe for this rule; runsc follows it.
// parity-runsc-flags: --ebpf --in-sandbox-cgroup=v2 --net-raw
#include <netinet/ip_icmp.h>

#include "ebpf_skb.h"

static uint16_t csum16(const void* data, int len) {
  const uint8_t* p = data;
  uint32_t sum = 0;
  for (; len > 1; len -= 2, p += 2) sum += (p[0] << 8) | p[1];
  if (len) sum += p[0] << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return htons(~sum & 0xffff);
}

static int g_type;  // SOCK_RAW or SOCK_DGRAM
static const char* g_cg;

// Sends an echo request to 127.0.0.1 and waits for something to come back.
static int ping_once(void) {
  if (cg_join(g_cg) < 0) return 10;
  int s = socket(AF_INET, g_type, IPPROTO_ICMP);
  if (s < 0) return 11;
  struct icmphdr h;
  memset(&h, 0, sizeof(h));
  h.type = ICMP_ECHO;
  h.un.echo.id = htons(0x4242);
  h.un.echo.sequence = htons(1);
  h.checksum = csum16(&h, sizeof(h));
  struct sockaddr_in to;
  memset(&to, 0, sizeof(to));
  to.sin_family = AF_INET;
  to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (sendto(s, &h, sizeof(h), 0, (struct sockaddr*)&to, sizeof(to)) != sizeof(h)) return 12;
  char buf[256];
  // Raw sockets also see the request itself; either way something arrives.
  if (!wait_fd(s, POLLIN, 2000) || recv(s, buf, sizeof(buf), 0) <= 0) return 13;
  return 0;
}

static int probe(int type, const char* what) {
  g_type = type;
  g_cg = what;
  int cg = cg_make(what);
  if (cg < 0) return -1;
  uint32_t uids[] = {0};
  int em = cnt_map(uids, 1), im = cnt_map(uids, 1);
  int ep = cnt_prog(em), ip = cnt_prog(im);
  CHECK(em >= 0 && im >= 0 && ep >= 0 && ip >= 0, "%s: programs load", what);
  CHECK_OK(prog_attach(cg, ep, AT_EGRESS, 0));
  CHECK_OK(prog_attach(cg, ip, AT_INGRESS, 0));
  int r = in_child(ping_once);
  CHECK(r == 0, "%s: echo round trip: %d", what, r);
  struct cnt e = cnt_get(em, 0), i = cnt_get(im, 0);
  printf("%s: egress %llu pkts %llu bytes, ingress %llu pkts %llu bytes\n", what, (unsigned long long)e.pkts, (unsigned long long)e.bytes, (unsigned long long)i.pkts, (unsigned long long)i.bytes);
  CHECK(e.pkts >= 1, "%s: egress program saw the echo request", what);
  CHECK(i.pkts >= 1, "%s: ingress program saw a delivery", what);
  return 0;
}

// Print-only probe for the socket-layer hook (CGROUP_SOCK create): which
// socket kinds does a denying program refuse? The hook is not part of the skb
// work; the native answer is recorded for it.
static int create_kinds(void) {
  if (cg_join("deny_create") < 0) return 1;
  int s;
  errno = 0;
  s = socket(AF_INET, SOCK_DGRAM, 0);
  printf("create-deny udp: %s\n", s < 0 ? strerror(errno) : "allowed");
  errno = 0;
  s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
  printf("create-deny raw icmp: %s\n", s < 0 ? strerror(errno) : "allowed");
  errno = 0;
  s = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
  printf("create-deny ping: %s\n", s < 0 ? strerror(errno) : "allowed");
  errno = 0;
  s = socket(AF_PACKET, SOCK_RAW, 0);
  printf("create-deny packet: %s\n", s < 0 ? strerror(errno) : "allowed");
  return 0;
}

int main(void) {
  CHECK_OK(cg_mount());
  probe(SOCK_RAW, "raw");
  probe(SOCK_DGRAM, "ping");
  int cg = cg_make("deny_create");
  int dp = load_t(PT_CGROUP_SOCK, AT_SOCK_CREATE, skb_deny_all, NINSN(skb_deny_all));
  if (cg >= 0 && dp >= 0 && prog_attach(cg, dp, AT_SOCK_CREATE, 0) == 0) in_child(create_kinds);
  PARITY_DONE();
}
