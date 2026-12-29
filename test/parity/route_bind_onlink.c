// ip_route_output_key_hash_rcu (net/ipv4/route.c): a flow with an output device (SO_BINDTODEVICE)
// whose FIB lookup fails is assumed on-link through that device. With no rules and no default
// route anywhere, an unbound connect() is ENETUNREACH and a bound one succeeds.
#include "route_policy.h"

int main(void) {
  policy_find_default();
  int e = route_del(rt, &defrt);
  CHECK(e == 0, "del default from main: %s", nl_errname(e));

  EXPECT_CONNECT("no default route, unbound", co(), ENETUNREACH);
  copts b = co();
  b.bind_dev = 1;
  EXPECT_CONNECT("no default route, SO_BINDTODEVICE eth0", b, 0);
  b.tcp = 1;
  EXPECT_CONNECT("no default route, tcp SO_BINDTODEVICE eth0", b, 0);
  PARITY_DONE();
}
