// parity-runsc-flags: --ebpf
// The uid selectors of route_policy_connect again under --ebpf, which Android's probe runs
// with: the socket owner (sk_uid: creator's fsuid at socket(), changed by fchown) is kept by
// different code there.
#include "route_policy.h"

int main(void) {
  policy_setup();
  rrule r = rule_tbl(AF_INET, 100, TBL);
  rule_uid(&r, 1000, 1000);
  rule_add_or_die(&r);
  copts u = co();
  u.as_uid = 1000;
  EXPECT_CONNECT("uidrange rule, creator uid 1000", u, 0);
  u.as_uid = 1001;
  EXPECT_CONNECT("uidrange rule, creator uid 1001", u, ENETUNREACH);
  EXPECT_CONNECT("uidrange rule, root", co(), ENETUNREACH);
  copts f = co();
  f.fchown_uid = 1000;
  EXPECT_CONNECT("uidrange rule, root socket fchown'd to 1000", f, 0);
  f.fchown_uid = 1001;
  EXPECT_CONNECT("uidrange rule, root socket fchown'd to 1001", f, ENETUNREACH);
  f.fchown_uid = 1000;
  f.tcp = 1;
  EXPECT_CONNECT("uidrange rule, tcp fchown'd to 1000", f, 0);
  // Android's own rule: "iif lo oif eth0 uidrange 0-0" matches root only when bound to eth0.
  rule_del_prio(rt, AF_INET, 100);
  r = rule_tbl(AF_INET, 100, TBL);
  rule_iif(&r, "lo");
  rule_oif(&r, "eth0");
  rule_uid(&r, 0, 0);
  rule_add_or_die(&r);
  copts b = co();
  b.bind_dev = 1;
  EXPECT_CONNECT("uidrange 0-0 oif eth0: root bound", b, 0);
  EXPECT_CONNECT("uidrange 0-0 oif eth0: root unbound", co(), ENETUNREACH);
  // A bound socket connects on-link when no rule matches, so it cannot show the uid; unbound can.
  copts f2 = co();
  f2.fchown_uid = 1000;
  EXPECT_CONNECT("uidrange 0-0 oif eth0: fchown'd to 1000, unbound", f2, ENETUNREACH);
  PARITY_DONE();
}
