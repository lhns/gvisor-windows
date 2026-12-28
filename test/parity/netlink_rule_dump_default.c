// RTM_GETRULE dump of a fresh namespace's FIB rules (net/core/fib_rules.c fib_nl_dumprule,
// net/ipv4/fib_rules.c, net/ipv6/fib6_rules.c): IPv4 has local(0), main(32766), default(32767);
// IPv6 local(0), main(32766). fib_rule_hdr fields and the attributes sent, in priority order.
// Android's RouteController dumps AF_INET and AF_INET6 first, then deletes what it finds.
#include "rtnl.h"

static void want_rule(const rrule *r, int family, uint32_t prio, uint32_t table) {
  rule_print(r);
  CHECK(r->family == family, "family %d want %d", r->family, family);
  CHECK(r->action == FR_ACT_TO_TBL, "action %d", r->action);
  // Priority 0 is not sent (fib_nl_fill_rule: rule->pref && ...).
  CHECK(r->prio == prio && ((r->seen & B(FRA_PRIORITY)) != 0) == (prio != 0), "prio %u want %u (seen %#llx)", r->prio, prio,
        (unsigned long long)r->seen);
  CHECK(r->proto == RTPROT_KERNEL && r->suppress == 0xffffffffu, "proto %d suppress_prefixlen %#x", r->proto, r->suppress);
  CHECK((r->seen & B(FRA_TABLE)) && r->table == table, "table %u want %u", r->table, table);
  CHECK(r->flags == 0 && r->dst_len == 0 && r->src_len == 0 && r->tos == 0, "hdr flags %#x dst %d src %d tos %d",
        r->flags, r->dst_len, r->src_len, r->tos);
  uint64_t other = r->seen & ~(B(FRA_PRIORITY) | B(FRA_TABLE) | B(FRA_PROTOCOL) | B(FRA_SUPPRESS_PREFIXLEN));
  CHECK(other == 0, "unexpected attributes %#llx", (unsigned long long)other);
}

int main(void) {
  int fd = rt_open();
  rrule v[64];
  int n = rule_dump(fd, AF_INET, v, 64);
  printf("AF_INET: %d rules\n", n);
  CHECK(n == 3, "ipv4 rule count %d", n);
  if (n == 3) {
    want_rule(&v[0], AF_INET, 0, RT_TABLE_LOCAL);
    want_rule(&v[1], AF_INET, 32766, RT_TABLE_MAIN);
    want_rule(&v[2], AF_INET, 32767, RT_TABLE_DEFAULT);
  }
  n = rule_dump(fd, AF_INET6, v, 64);
  printf("AF_INET6: %d rules\n", n);
  CHECK(n == 2, "ipv6 rule count %d", n);
  if (n == 2) {
    want_rule(&v[0], AF_INET6, 0, RT_TABLE_LOCAL);
    want_rule(&v[1], AF_INET6, 32766, RT_TABLE_MAIN);
  }
  // AF_UNSPEC: every family's rules; natively IPv4, then ipmr (128) and ip6mr (129) rules, then IPv6
  // (the kernel's multicast routing tables are ignored here).
  n = rule_dump(fd, AF_UNSPEC, v, 64);
  printf("AF_UNSPEC: %d rules\n", n);
  int v4 = 0, v6 = 0, seen6 = 0, order = 1;
  for (int i = 0; i < n; i++) {
    rule_print(&v[i]);
    if (v[i].family == AF_INET) { v4++; if (seen6) order = 0; }
    if (v[i].family == AF_INET6) { v6++; seen6 = 1; }
  }
  CHECK(v4 == 3 && v6 == 2, "AF_UNSPEC dump has %d IPv4 and %d IPv6 rules", v4, v6);
  CHECK(order, "IPv4 rules come before IPv6 rules");
  // An unknown family dumps nothing, without an error.
  n = rule_dump(fd, 99, v, 64);
  printf("family 99: %d\n", n);
  CHECK(n == 0, "family 99 dump: %d", n);
  PARITY_DONE();
}
