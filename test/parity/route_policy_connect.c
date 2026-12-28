// Policy routing as connect() sees it (net/core/fib_rules.c, net/ipv4/fib_rules.c,
// fib6_rules.c; ADR 0082): the default route lives only in table 1002, so a rule has to select
// it. fwmark, uidrange (creator uid and fchown), oif, iif, priority order, rule actions
// unreachable/prohibit/blackhole, the same as route types, throw falling through, missing
// tables, TCP, and an IPv6 prohibit route.
#include "route_policy.h"

static rroute type_route(int family, int type, uint32_t table) {
  rroute r = route_new(family, type);
  route_dst(&r, family == AF_INET6 ? "2001:db8::" : "0.0.0.0", family == AF_INET6 ? 32 : 0);
  route_table(&r, table);
  return r;
}

static void rule_mark_tbl(int family, uint32_t prio, uint32_t table) {
  rrule r = rule_tbl(family, prio, table);
  rule_mark(&r, 0x64, 0xffff);
  rule_add_or_die(&r);
}

int main(void) {
  policy_setup();
  copts m = co();
  m.mark = 0x64;

  EXPECT_CONNECT("no rule, unmarked", co(), ENETUNREACH);
  EXPECT_CONNECT("no rule, marked", m, ENETUNREACH);

  // fwmark
  rule_mark_tbl(AF_INET, 100, TBL);
  EXPECT_CONNECT("mark rule, marked", m, 0);
  EXPECT_CONNECT("mark rule, unmarked", co(), ENETUNREACH);
  copts m2 = co();
  m2.mark = 0x65;
  EXPECT_CONNECT("mark rule, other mark", m2, ENETUNREACH);
  copts m3 = co();
  m3.mark = 0x10064;  // outside the 0xffff mask
  EXPECT_CONNECT("mark rule, mark with high bits", m3, 0);
  // TCP: a routing failure is immediate on a non-blocking connect.
  copts t = m;
  t.tcp = 1;
  EXPECT_CONNECT("mark rule, tcp marked", t, 0);
  copts tu = co();
  tu.tcp = 1;
  EXPECT_CONNECT("mark rule, tcp unmarked", tu, ENETUNREACH);
  rule_del_prio(rt, AF_INET, 100);
  EXPECT_CONNECT("rule deleted again", m, ENETUNREACH);

  // iif
  rrule r = rule_tbl(AF_INET, 100, TBL);
  rule_iif(&r, "lo");
  rule_add_or_die(&r);
  EXPECT_CONNECT("iif lo rule matches local traffic", co(), 0);
  rule_del_prio(rt, AF_INET, 100);
  r = rule_tbl(AF_INET, 100, TBL);
  rule_iif(&r, "eth0");
  rule_add_or_die(&r);
  EXPECT_CONNECT("iif eth0 rule does not match local traffic", co(), ENETUNREACH);
  rule_del_prio(rt, AF_INET, 100);
  r = rule_tbl(AF_INET, 100, TBL);
  rule_iif(&r, "nosuch0");
  rule_add_or_die(&r);
  EXPECT_CONNECT("iif of a missing device never matches", co(), ENETUNREACH);
  rule_del_prio(rt, AF_INET, 100);

  // oif
  r = rule_tbl(AF_INET, 100, TBL);
  rule_oif(&r, "eth0");
  rule_add_or_die(&r);
  EXPECT_CONNECT("oif rule, unbound", co(), ENETUNREACH);
  copts b = co();
  b.bind_dev = 1;
  // Not a discriminating probe: with an oif and no usable route ip_route_output_key_hash_rcu
  // assumes the destination is on-link, so a bound socket connects either way.
  EXPECT_CONNECT("oif rule, SO_BINDTODEVICE eth0", b, 0);
  rule_del_prio(rt, AF_INET, 100);

  // uid
  r = rule_tbl(AF_INET, 100, TBL);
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
  rule_del_prio(rt, AF_INET, 100);

  // rule actions, with no selector: they catch everything
  const struct { int act, want; const char *n; } acts[] = {
      {FR_ACT_UNREACHABLE, ENETUNREACH, "unreachable"}, {FR_ACT_PROHIBIT, EACCES, "prohibit"},
      {FR_ACT_BLACKHOLE, EINVAL, "blackhole"}};
  for (int i = 0; i < 3; i++) {
    rrule a = rule_new(AF_INET, acts[i].act);
    rule_prio(&a, 100);
    rule_add_or_die(&a);
    EXPECT_CONNECT(acts[i].n, m, acts[i].want);
    rule_del_prio(rt, AF_INET, 100);
  }

  // route types in a table the rule points to (fib_props: unreachable is EHOSTUNREACH, unlike the rule action)
  const struct { int type, want; const char *n; } types[] = {
      {RTN_UNREACHABLE, EHOSTUNREACH, "unreachable route"}, {RTN_PROHIBIT, EACCES, "prohibit route"},
      {RTN_BLACKHOLE, EINVAL, "blackhole route"}};
  for (int i = 0; i < 3; i++) {
    rroute tr = type_route(AF_INET, types[i].type, 1003);
    CHECK(route_add(rt, &tr) == 0, "add %s", types[i].n);
    rule_mark_tbl(AF_INET, 100, 1003);
    rule_mark_tbl(AF_INET, 200, TBL);
    EXPECT_CONNECT(types[i].n, m, types[i].want);
    rule_del_prio(rt, AF_INET, 100);
    rule_del_prio(rt, AF_INET, 200);
    CHECK(route_del(rt, &tr) == 0, "del %s", types[i].n);
  }
  // throw: the lookup goes on with the next rule
  rroute th = type_route(AF_INET, RTN_THROW, 1003);
  CHECK(route_add(rt, &th) == 0, "add throw");
  rule_mark_tbl(AF_INET, 100, 1003);
  EXPECT_CONNECT("throw route alone", m, ENETUNREACH);
  rule_mark_tbl(AF_INET, 200, TBL);
  EXPECT_CONNECT("throw route, next rule has the route", m, 0);
  rule_del_prio(rt, AF_INET, 100);
  rule_del_prio(rt, AF_INET, 200);
  CHECK(route_del(rt, &th) == 0, "del throw");

  // a rule pointing at a table that holds nothing falls through
  rule_mark_tbl(AF_INET, 100, 1099);
  rule_mark_tbl(AF_INET, 200, TBL);
  EXPECT_CONNECT("rule to an empty table falls through", m, 0);
  rule_del_prio(rt, AF_INET, 100);
  rule_del_prio(rt, AF_INET, 200);

  // priority: the first matching rule wins
  rrule un = rule_new(AF_INET, FR_ACT_UNREACHABLE);
  rule_prio(&un, 50);
  rule_mark(&un, 0x64, 0xffff);
  rule_add_or_die(&un);
  rule_mark_tbl(AF_INET, 100, TBL);
  EXPECT_CONNECT("unreachable at 50 beats lookup at 100", m, ENETUNREACH);
  rule_del_prio(rt, AF_INET, 50);
  rule_del_prio(rt, AF_INET, 100);
  rule_mark_tbl(AF_INET, 50, TBL);
  rule_prio(rule_mark(&un, 0x64, 0xffff), 100);
  rule_add_or_die(&un);
  EXPECT_CONNECT("lookup at 50 beats unreachable at 100", m, 0);
  rule_del_prio(rt, AF_INET, 50);
  rule_del_prio(rt, AF_INET, 100);

  // IPv6: a prohibit route selected by mark
  rroute p6 = type_route(AF_INET6, RTN_PROHIBIT, TBL);
  CHECK(route_add(rt, &p6) == 0, "add v6 prohibit");
  rule_mark_tbl(AF_INET6, 100, TBL);
  copts v6 = co();
  v6.family = AF_INET6;
  v6.dst = "2001:db8::1";
  EXPECT_CONNECT("v6 unmarked", v6, ENETUNREACH);
  v6.mark = 0x64;
  EXPECT_CONNECT("v6 marked, prohibit route", v6, EACCES);
  rule_del_prio(rt, AF_INET6, 100);
  EXPECT_CONNECT("v6 marked, rule gone", v6, ENETUNREACH);

  PARITY_DONE();
}
