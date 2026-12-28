// FRA_SUPPRESS_PREFIXLEN (wg-quick, Tailscale: `ip rule add table main suppress_prefixlength 0`;
// net/core/fib_rules.c fib_rules_lookup, net/ipv4/fib_rules.c fib4_rule_suppress): a route of the
// rule's table whose prefix length is <= the value is rejected and the walk continues with the
// next rule. The default route is back in main; an unreachable rule behind the suppressing one
// shows what was suppressed. The gateway is on the connected (/n, n > 0) route.
#include "route_policy.h"

int main(void) {
  policy_find_default();
  char gw[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, defrt.gw, gw, sizeof gw);
  copts viagw = co();
  viagw.dst = gw;

  rrule un = rule_new(AF_INET, FR_ACT_UNREACHABLE);
  rule_prio(&un, 150);
  rule_add_or_die(&un);

  EXPECT_CONNECT("unreachable rule 150, no suppression: default route in main", co(), 0);

  rrule s = rule_tbl(AF_INET, 100, RT_TABLE_MAIN);
  rule_suppress(&s, 0);
  rule_add_or_die(&s);
  EXPECT_CONNECT("suppress 0: the default route is rejected", co(), ENETUNREACH);
  EXPECT_CONNECT("suppress 0: the connected route stays", viagw, 0);

  rrule v[64];
  int n = rule_dump(rt, AF_INET, v, 64), seen = 0;
  for (int i = 0; i < n; i++) {
    if (v[i].prio == 100) {
      seen++;
      CHECK((v[i].seen & B(FRA_SUPPRESS_PREFIXLEN)) && v[i].suppress == 0, "dump: suppress %u, want 0", v[i].suppress);
    } else if (v[i].prio == 150 || v[i].prio == 32766) {
      CHECK(v[i].suppress == 0xffffffffu, "dump of prio %u: suppress %#x, want -1", v[i].prio, v[i].suppress);
    }
  }
  CHECK(seen == 1, "rule 100 in the dump (%d)", seen);

  // The same rule again (NLM_F_EXCL) exists; one with another value does not.
  CHECK(RULE_ADD(rt, &s) == -EEXIST, "same suppress rule again");
  rule_del_prio(rt, AF_INET, 100);
  rule_suppress(&s, 32);
  rule_add_or_die(&s);
  EXPECT_CONNECT("suppress 32: every route of main is rejected (default)", co(), ENETUNREACH);
  EXPECT_CONNECT("suppress 32: every route of main is rejected (connected)", viagw, ENETUNREACH);
  rule_del_prio(rt, AF_INET, 100);

  s = rule_tbl(AF_INET, 100, RT_TABLE_MAIN);
  rule_add_or_die(&s);
  EXPECT_CONNECT("rule 100 without suppression", co(), 0);
  PARITY_DONE();
}
