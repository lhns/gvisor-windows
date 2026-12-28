// Routing tables over netlink (net/ipv4/fib_frontend.c rtm_to_fib_config, fib_trie.c,
// fib_semantics.c): RTA_TABLE and rtm_table on NEWROUTE/DELROUTE, both on every dumped route
// (rtm_table is 252 for ids over 255), separate tables never conflict, DELROUTE is per table,
// and the route types throw/unreachable/prohibit/blackhole round-trip. Netd keeps per-interface
// tables 1000+ifindex and legacy tables 97..99.
#include "rtnl.h"

static int fd;

static int cnt_table(rroute *v, int n, uint32_t table) {
  int c = 0;
  for (int i = 0; i < n; i++) c += v[i].table == table;
  return c;
}

int main(void) {
  fd = rt_open();
  int ifx = eth0_index();
  static rroute v[256];
  int n;

  // Table ids: attribute (> 255) and header (< 256).
  rroute a = route_new(AF_INET, RTN_UNICAST);
  route_dst(&a, "10.20.0.0", 16);
  route_oif(&a, ifx);
  a.scope = RT_SCOPE_LINK;
  route_table(&a, 1002);
  CHECK(route_add(fd, &a) == 0, "add to table 1002 via RTA_TABLE");
  rroute b = a;
  b.seen &= ~B(RTA_TABLE);
  b.table = 99;  // only in rtm_table
  CHECK(route_add(fd, &b) == 0, "add to table 99 via rtm_table");
  rroute c = a;
  c.seen &= ~B(RTA_TABLE);
  c.table = 0;  // main
  CHECK(route_add(fd, &c) == 0, "add to main via rtm_table 0");
  rroute c2 = a;
  c2.table = 254;
  CHECK(route_add(fd, &c2) == -EEXIST, "same route in main again: EEXIST");
  CHECK(route_add(fd, &a) == -EEXIST, "same route in 1002 again: EEXIST");
  rroute d = a;
  d.seen &= ~B(RTA_TABLE);
  d.table = 99;
  CHECK(route_add(fd, &d) == -EEXIST, "same route in 99 again: EEXIST");

  n = route_dump(fd, AF_INET, v, 256);
  rt_dump_print(fd, AF_INET);
  int bad_attr = 0;
  for (int i = 0; i < n; i++) {
    if (!(v[i].seen & B(RTA_TABLE))) bad_attr++;
    uint8_t want_hdr = v[i].table < 256 ? v[i].table : RT_TABLE_COMPAT;
    CHECK(v[i].hdr_table == want_hdr, "rtm_table %d for table %u", v[i].hdr_table, v[i].table);
  }
  CHECK(bad_attr == 0, "%d routes without RTA_TABLE", bad_attr);
  rroute *r1 = route_find(v, n, 1002, "10.20.0.0", 16, RTN_UNICAST);
  rroute *r2 = route_find(v, n, 99, "10.20.0.0", 16, RTN_UNICAST);
  rroute *r3 = route_find(v, n, RT_TABLE_MAIN, "10.20.0.0", 16, RTN_UNICAST);
  CHECK(r1 && r2 && r3, "10.20.0.0/16 in 1002 (%p), 99 (%p) and main (%p)", (void *)r1, (void *)r2, (void *)r3);
  CHECK(cnt_table(v, n, RT_TABLE_LOCAL) > 0, "table local has routes");
  CHECK(cnt_table(v, n, RT_TABLE_MAIN) > 0, "table main has routes");
  // Tables come out in one block each: no table's routes are split by another table's.
  int split = 0;
  uint32_t seen_t[64], nt = 0;
  for (int i = 0; i < n; i++) {
    if (nt && seen_t[nt - 1] == v[i].table) continue;
    for (uint32_t k = 0; k < nt; k++) split |= seen_t[k] == v[i].table;
    if (nt < 64) seen_t[nt++] = v[i].table;
  }
  printf("table order:");
  for (uint32_t k = 0; k < nt; k++) printf(" %u", seen_t[k]);
  printf("\n");
  CHECK(!split, "a table's routes are not contiguous in the dump");

  // DELROUTE is per table.
  CHECK(route_del(fd, &a) == 0, "del from 1002");
  n = route_dump(fd, AF_INET, v, 256);
  CHECK(!route_find(v, n, 1002, "10.20.0.0", 16, -1), "gone from 1002");
  CHECK(route_find(v, n, 99, "10.20.0.0", 16, -1) && route_find(v, n, RT_TABLE_MAIN, "10.20.0.0", 16, -1),
        "still in 99 and main");
  CHECK(route_del(fd, &a) == -ESRCH, "del from 1002 again: ESRCH");
  rroute w = a;
  w.table = 1003;
  CHECK(route_del(fd, &w) == -ESRCH, "del from an empty table: ESRCH");
  CHECK(route_del(fd, &d) == 0, "del from 99 via rtm_table");
  CHECK(route_del(fd, &c) == 0, "del from main via rtm_table 0");

  // Route types.
  const struct { int type; const char *dst; } types[] = {
      {RTN_THROW, "198.51.100.0"}, {RTN_UNREACHABLE, "198.51.101.0"}, {RTN_PROHIBIT, "198.51.102.0"},
      {RTN_BLACKHOLE, "198.51.103.0"}};
  for (int i = 0; i < 4; i++) {
    rroute t = route_new(AF_INET, types[i].type);
    route_dst(&t, types[i].dst, 24);
    route_table(&t, 1002);
    CHECK(route_add(fd, &t) == 0, "add type %d", types[i].type);
  }
  n = route_dump(fd, AF_INET, v, 256);
  for (int i = 0; i < 4; i++) {
    rroute *t = route_find(v, n, 1002, types[i].dst, 24, types[i].type);
    CHECK(t != NULL, "type %d dumped with its rtm_type", types[i].type);
    if (t) {
      route_print(t);
      CHECK(!(t->seen & B(RTA_OIF)) && !(t->seen & B(RTA_GATEWAY)), "type %d has no nexthop", types[i].type);
    }
  }
  // The same prefixes in main are not a conflict.
  rroute m = route_new(AF_INET, RTN_UNREACHABLE);
  route_dst(&m, "198.51.100.0", 24);
  CHECK(route_add(fd, &m) == 0, "same prefix, other type, in main");
  // A type must match on delete.
  rroute wt = route_new(AF_INET, RTN_PROHIBIT);
  route_dst(&wt, "198.51.100.0", 24);
  route_table(&wt, 1002);
  CHECK(route_del(fd, &wt) == -ESRCH, "del with a different type: ESRCH");
  // Same prefix, a different type, in the same table: EEXIST (same priority).
  rroute dup = route_new(AF_INET, RTN_PROHIBIT);
  route_dst(&dup, "198.51.101.0", 24);
  route_table(&dup, 1002);
  CHECK(route_add(fd, &dup) == -EEXIST, "same prefix in 1002 with another type: EEXIST");

  // A default route in a table: lookup by prefix length is per table.
  rroute def = route_new(AF_INET, RTN_UNICAST);
  route_oif(&def, ifx);
  route_gw(&def, "172.17.0.1");
  route_table(&def, 1004);
  int e = route_add(fd, &def);
  printf("default route with gateway in 1004: %s\n", nl_errname(e));
  CHECK(e == 0, "default route in 1004: %s", nl_errname(e));
  n = route_dump(fd, AF_INET, v, 256);
  CHECK(route_find(v, n, 1004, NULL, 0, RTN_UNICAST) != NULL, "default route in 1004 dumped");
  PARITY_DONE();
}
