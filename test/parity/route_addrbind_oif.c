// A socket bound to a local ADDRESS has no oif (Linux: only SO_BINDTODEVICE, a scope id or
// pktinfo set one), so `oif eth0` rules do not match it and the IPv4 on-link fallback of
// ip_route_output_key_hash_rcu does not apply (ADR 0082). The default route sits only in table
// 1002; table main has none.
#include <netinet/in.h>

#include "route_policy.h"

// sendto on an address-bound UDP socket: the unconnected send path routes like connect.
static int udp_sendto_addrbound(void) {
  int s = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
  if (s < 0) return -errno;
  struct sockaddr_in b, d;
  memset(&b, 0, sizeof b);
  b.sin_family = AF_INET;
  b.sin_addr.s_addr = eth0_ip;
  if (bind(s, (void *)&b, sizeof b) < 0) { int e = errno; close(s); return -e; }
  memset(&d, 0, sizeof d);
  d.sin_family = AF_INET;
  d.sin_port = htons(9);
  inet_pton(AF_INET, TARGET, &d.sin_addr);
  int rc = sendto(s, "x", 1, 0, (void *)&d, sizeof d) < 0 ? -errno : 0;
  close(s);
  return rc;
}

int main(void) {
  policy_setup();
  copts a = co(), at = co(), d = co(), dt = co();
  a.bind_addr = 1;
  at.bind_addr = 1;
  at.tcp = 1;
  d.bind_dev = 1;
  dt.bind_dev = 1;
  dt.tcp = 1;

  EXPECT_CONNECT("no rule, unbound", co(), ENETUNREACH);
  EXPECT_CONNECT("no rule, udp bound to address", a, ENETUNREACH);
  EXPECT_CONNECT("no rule, tcp bound to address", at, ENETUNREACH);
  CHECK(udp_sendto_addrbound() == -ENETUNREACH, "no rule, udp sendto bound to address: %d", udp_sendto_addrbound());

  rrule r = rule_tbl(AF_INET, 100, TBL);
  rule_oif(&r, "eth0");
  rule_add_or_die(&r);
  EXPECT_CONNECT("oif rule, SO_BINDTODEVICE udp", d, 0);
  EXPECT_CONNECT("oif rule, SO_BINDTODEVICE tcp", dt, 0);
  EXPECT_CONNECT("oif rule, udp bound to address", a, ENETUNREACH);
  EXPECT_CONNECT("oif rule, tcp bound to address", at, ENETUNREACH);
  CHECK(udp_sendto_addrbound() == -ENETUNREACH, "oif rule, udp sendto bound to address: %d", udp_sendto_addrbound());
  PARITY_DONE();
}
