// Deleting an interface's last IPv4 address disables IP on it: every IPv4 route through the
// interface goes, in every table (net/ipv4/fib_frontend.c fib_inetaddr_event -> fib_disable_ip
// -> fib_sync_down_dev), while routes without a nexthop (throw) stay. Adding the address back
// restores the connected route and table local only, not routes that had been added.
#include "rtnl.h"

static int fd, ifx;
static rroute v[256];

static int via_eth0(int *main_default, int *main_conn, int *t1002, int *local, int *throw_left) {
  int n = route_dump(fd, AF_INET, v, 256), c = 0;
  *main_default = *main_conn = *t1002 = *local = *throw_left = 0;
  for (int i = 0; i < n; i++) {
    if (v[i].type == RTN_THROW && v[i].table == 1002) *throw_left = 1;
    if (v[i].oif != (uint32_t)ifx) continue;
    c++;
    if (v[i].table == RT_TABLE_MAIN && v[i].dst_len == 0) (*main_default)++;
    if (v[i].table == RT_TABLE_MAIN && v[i].proto == RTPROT_KERNEL) (*main_conn)++;
    if (v[i].table == 1002) (*t1002)++;
    if (v[i].table == RT_TABLE_LOCAL) (*local)++;
  }
  return c;
}

static int addr_op(int cmd, int flags, int plen, uint32_t ip, uint32_t brd) {
  struct ifaddrmsg a;
  memset(&a, 0, sizeof a);
  a.ifa_family = AF_INET;
  a.ifa_prefixlen = plen;
  a.ifa_index = ifx;
  nlm m;
  nlm_init(&m, cmd, flags, &a, sizeof a);
  nlm_attr(&m, IFA_LOCAL, &ip, 4);
  nlm_attr(&m, IFA_ADDRESS, &ip, 4);
  if (brd) nlm_attr(&m, IFA_BROADCAST, &brd, 4);
  return rt_talk(fd, &m, NULL, 0, NULL);
}

int main(void) {
  fd = rt_open();
  ifx = eth0_index();
  uint32_t ip = eth0_ipv4();
  int n = route_dump(fd, AF_INET, v, 256), plen = 0;
  for (int i = 0; i < n; i++)
    if (v[i].table == RT_TABLE_MAIN && v[i].proto == RTPROT_KERNEL && v[i].oif == (uint32_t)ifx) plen = v[i].dst_len;
  CHECK(plen > 0, "connected route found");
  uint32_t mask = htonl(~0u << (32 - plen)), brd = ip | ~mask;

  rroute a = route_new(AF_INET, RTN_UNICAST);
  route_dst(&a, "10.40.0.0", 16);
  route_oif(&a, ifx);
  a.scope = RT_SCOPE_LINK;
  route_table(&a, 1002);
  CHECK(route_add(fd, &a) == 0, "add route in 1002");
  rroute t = route_new(AF_INET, RTN_THROW);
  route_dst(&t, "10.41.0.0", 16);
  route_table(&t, 1002);
  CHECK(route_add(fd, &t) == 0, "add throw route in 1002");

  int d, c, t1, l, th;
  int total = via_eth0(&d, &c, &t1, &l, &th);
  printf("before: %d routes via eth0: main default %d, connected %d, 1002 %d, local %d, throw %d\n", total, d, c, t1, l, th);
  CHECK(d == 1 && c == 1 && t1 == 1 && l >= 2 && th == 1, "setup");

  CHECK(addr_op(RTM_DELADDR, 0, plen, ip, 0) == 0, "delete eth0's address");
  total = via_eth0(&d, &c, &t1, &l, &th);
  printf("deleted: %d routes via eth0: main default %d, connected %d, 1002 %d, local %d, throw %d\n", total, d, c, t1, l, th);
  CHECK(total == 0, "%d IPv4 routes through eth0 remain", total);
  CHECK(th == 1, "the throw route (no nexthop) stays");

  CHECK(addr_op(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, plen, ip, brd) == 0, "add the address back");
  total = via_eth0(&d, &c, &t1, &l, &th);
  printf("re-added: %d routes via eth0: main default %d, connected %d, 1002 %d, local %d, throw %d\n", total, d, c, t1, l, th);
  CHECK(d == 0 && c == 1 && t1 == 0, "only the connected route returns (default %d, connected %d, 1002 %d)", d, c, t1);
  CHECK(l >= 2, "table local entries return (%d)", l);
  CHECK(th == 1, "throw route still there");
  rt_dump_print(fd, AF_INET);
  PARITY_DONE();
}
