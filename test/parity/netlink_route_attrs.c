// What a route dump tells Linux userspace (net/ipv4/fib_semantics.c fib_dump_info,
// net/ipv6/route.c rt6_fill_node; fib_frontend.c fib_add_ifaddr): the kernel's connected route
// (proto kernel, scope link, RTA_PREFSRC), a user route's protocol/scope/priority round-trip,
// IPv6 routes always carrying RTA_PRIORITY and RTA_PREF, and table local (255) derived from the
// addresses (local, broadcast, loopback), while main holds no loopback routes.
#include "rtnl.h"

static int fd;
static rroute v[256];

int main(void) {
  fd = rt_open();
  int ifx = eth0_index();
  uint32_t ip = eth0_ipv4();
  rt_dump_print(fd, AF_INET);
  rt_dump_print(fd, AF_INET6);
  int n = route_dump(fd, AF_INET, v, 256);

  // eth0's connected route.
  rroute *conn = NULL;
  for (int i = 0; i < n; i++)
    if (v[i].table == RT_TABLE_MAIN && v[i].proto == RTPROT_KERNEL && v[i].oif == (uint32_t)ifx) conn = &v[i];
  CHECK(conn != NULL, "kernel route of eth0 in main");
  int plen = 16;
  if (conn) {
    plen = conn->dst_len;
    CHECK(conn->scope == RT_SCOPE_LINK && conn->type == RTN_UNICAST, "connected: scope %d type %d", conn->scope, conn->type);
    CHECK((conn->seen & B(RTA_PREFSRC)) && memcmp(conn->prefsrc, &ip, 4) == 0, "connected route RTA_PREFSRC is eth0's address");
    CHECK(!(conn->seen & B(RTA_GATEWAY)), "connected route has no gateway");
  }
  uint32_t mask = plen ? htonl(~0u << (32 - plen)) : 0, brd = ip | ~mask;

  // A user route's protocol, scope and priority; one with a gateway and no priority.
  rroute gwr;
  int have_gw = 0;
  for (int i = 0; i < n; i++)
    if (v[i].table == RT_TABLE_MAIN && v[i].dst_len == 0 && (v[i].seen & B(RTA_GATEWAY))) { gwr = v[i]; have_gw = 1; }
  CHECK(have_gw, "container has a default route");
  rroute a = route_new(AF_INET, RTN_UNICAST);
  route_dst(&a, "10.30.0.0", 16);
  route_oif(&a, ifx);
  route_prio(&a, 77);
  a.scope = RT_SCOPE_LINK;
  a.proto = RTPROT_STATIC;
  CHECK(route_add(fd, &a) == 0, "add 10.30/16");
  rroute b = route_new(AF_INET, RTN_UNICAST);
  route_dst(&b, "10.31.0.0", 16);
  memcpy(b.gw, gwr.gw, 4);
  b.seen |= B(RTA_GATEWAY);
  b.proto = RTPROT_BOOT;
  CHECK(route_add(fd, &b) == 0, "add 10.31/16 via gateway");
  n = route_dump(fd, AF_INET, v, 256);
  rroute *ra = route_find(v, n, RT_TABLE_MAIN, "10.30.0.0", 16, RTN_UNICAST);
  rroute *rb = route_find(v, n, RT_TABLE_MAIN, "10.31.0.0", 16, RTN_UNICAST);
  CHECK(ra && ra->proto == RTPROT_STATIC && ra->scope == RT_SCOPE_LINK && (ra->seen & B(RTA_PRIORITY)) && ra->prio == 77 &&
            ra->oif == (uint32_t)ifx && !(ra->seen & B(RTA_GATEWAY)),
        "10.30/16 round trip");
  CHECK(rb && rb->proto == RTPROT_BOOT && rb->scope == RT_SCOPE_UNIVERSE && !(rb->seen & B(RTA_PRIORITY)) &&
            (rb->seen & B(RTA_GATEWAY)) && memcmp(rb->gw, gwr.gw, 4) == 0 && rb->oif == (uint32_t)ifx,
        "10.31/16 round trip");

  // Table local.
  char s[32];
  inet_ntop(AF_INET, &ip, s, sizeof s);
  rroute *l = route_find(v, n, RT_TABLE_LOCAL, s, 32, RTN_LOCAL);
  CHECK(l && l->proto == RTPROT_KERNEL && l->scope == RT_SCOPE_HOST && l->oif == (uint32_t)ifx &&
            (l->seen & B(RTA_PREFSRC)) && memcmp(l->prefsrc, &ip, 4) == 0,
        "local <eth0 address>");
  inet_ntop(AF_INET, &brd, s, sizeof s);
  l = route_find(v, n, RT_TABLE_LOCAL, s, 32, RTN_BROADCAST);
  CHECK(l && l->proto == RTPROT_KERNEL && l->scope == RT_SCOPE_LINK && l->oif == (uint32_t)ifx &&
            (l->seen & B(RTA_PREFSRC)) && memcmp(l->prefsrc, &ip, 4) == 0,
        "broadcast %s", s);
  uint32_t lo = htonl(INADDR_LOOPBACK);
  l = route_find(v, n, RT_TABLE_LOCAL, "127.0.0.0", 8, RTN_LOCAL);
  CHECK(l && l->scope == RT_SCOPE_HOST && l->oif == 1 && (l->seen & B(RTA_PREFSRC)) && memcmp(l->prefsrc, &lo, 4) == 0,
        "local 127.0.0.0/8");
  l = route_find(v, n, RT_TABLE_LOCAL, "127.0.0.1", 32, RTN_LOCAL);
  CHECK(l && l->scope == RT_SCOPE_HOST && l->oif == 1, "local 127.0.0.1");
  l = route_find(v, n, RT_TABLE_LOCAL, "127.255.255.255", 32, RTN_BROADCAST);
  CHECK(l && l->scope == RT_SCOPE_LINK && l->oif == 1, "broadcast 127.255.255.255");
  for (int i = 0; i < n; i++) {
    CHECK(!(v[i].table == RT_TABLE_MAIN && v[i].oif == 1), "main holds a loopback route");
    CHECK(!(v[i].table == RT_TABLE_MAIN && (v[i].type == RTN_LOCAL || v[i].type == RTN_BROADCAST)), "main holds a local/broadcast route");
  }

  // IPv6 (eth0 has IPv6 disabled in a docker container: no device routes, but typed routes work).
  rroute c = route_new(AF_INET6, RTN_UNREACHABLE);
  route_dst(&c, "2001:db8:1::", 64);
  c.proto = RTPROT_STATIC;
  route_prio(&c, 55);
  int e = route_add(fd, &c);
  CHECK(e == 0, "add v6 route: %s", nl_errname(e));
  n = route_dump(fd, AF_INET6, v, 256);
  CHECK(n > 0, "ipv6 routes exist");
  for (int i = 0; i < n; i++) {
    CHECK((v[i].seen & B(RTA_PRIORITY)) && (v[i].seen & B(RTA_PREF)) && (v[i].seen & B(RTA_TABLE)),
          "v6 route %d lacks RTA_PRIORITY/RTA_PREF/RTA_TABLE (seen %#llx)", i, (unsigned long long)v[i].seen);
  }
  rroute *rc = route_find(v, n, RT_TABLE_MAIN, "2001:db8:1::", 64, RTN_UNREACHABLE);
  CHECK(rc && rc->prio == 55 && rc->proto == RTPROT_STATIC && rc->pref == 0, "v6 round trip");
  rroute *l6 = route_find(v, n, RT_TABLE_LOCAL, "::1", 128, RTN_LOCAL);
  CHECK(l6 && l6->oif == 1 && l6->prio == 0 && l6->proto == RTPROT_KERNEL, "local ::1");
  for (int i = 0; i < n; i++) CHECK(!(v[i].table == RT_TABLE_MAIN && v[i].oif == 1 && v[i].type == RTN_UNICAST), "main holds a v6 loopback route");
  PARITY_DONE();
}
