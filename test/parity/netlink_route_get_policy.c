// RTM_GETROUTE (no dump) runs a real lookup with RTA_MARK, RTA_UID and RTA_OIF in the flow
// (net/ipv4/route.c inet_rtm_getroute) and answers with the route the rules selected: RTA_TABLE
// of the reply is the table it came from.
#include "route_policy.h"

// Natively the reply names table main (254) and RTM_F_CLONED whichever table answered, so the
// selected route is told by its gateway: only the default route in TBL has one.
static int get_table(int fd, uint32_t mark, int uid, int oif, uint32_t *gw, uint32_t *out_oif) {
  struct rtmsg rm;
  memset(&rm, 0, sizeof rm);
  rm.rtm_family = AF_INET;
  rm.rtm_dst_len = 32;
  nlm m;
  nlm_init(&m, RTM_GETROUTE, 0, &rm, sizeof rm);
  uint32_t dst;
  inet_pton(AF_INET, TARGET, &dst);
  nlm_attr(&m, RTA_DST, &dst, 4);
  if (mark) nlm_u32(&m, RTA_MARK, mark);
  if (uid >= 0) nlm_u32(&m, RTA_UID, uid);
  if (oif) nlm_u32(&m, RTA_OIF, oif);
  static char buf[8192];
  int len;
  int e = rt_talk(fd, &m, buf, sizeof buf, &len);
  if (e) return e;
  int off = 0;
  struct nlmsghdr *h = nl_nth(buf, len, &off);
  if (!h || h->nlmsg_type != RTM_NEWROUTE) return -EIO;
  rroute r;
  route_parse(h, &r);
  route_print(&r);
  *gw = (r.seen & B(RTA_GATEWAY)) ? *(uint32_t *)r.gw : 0;
  if (out_oif) *out_oif = r.oif;
  return 0;
}

int main(void) {
  policy_setup();
  uint32_t t = 0, o = 0;
  int e = get_table(rt, 0, -1, 0, &t, NULL);
  CHECK(e == -ENETUNREACH, "no rule selects 1002: %s", nl_errname(e));
  rrule r = rule_tbl(AF_INET, 100, TBL);
  rule_mark(&r, 0x64, 0xffff);
  rule_add_or_die(&r);
  e = get_table(rt, 0x64, -1, 0, &t, &o);
  CHECK(e == 0 && t != 0 && o == (uint32_t)eth0_ifx, "marked: %s gateway %#x oif %u", nl_errname(e), t, o);
  e = get_table(rt, 0, -1, 0, &t, NULL);
  CHECK(e == -ENETUNREACH, "unmarked: %s", nl_errname(e));
  rule_del_prio(rt, AF_INET, 100);

  r = rule_tbl(AF_INET, 100, TBL);
  rule_uid(&r, 1000, 1000);
  rule_add_or_die(&r);
  e = get_table(rt, 0, 1000, 0, &t, NULL);
  CHECK(e == 0 && t != 0, "uid 1000: %s gateway %#x", nl_errname(e), t);
  e = get_table(rt, 0, 1001, 0, &t, NULL);
  CHECK(e == -ENETUNREACH, "uid 1001: %s", nl_errname(e));
  rule_del_prio(rt, AF_INET, 100);

  r = rule_tbl(AF_INET, 100, TBL);
  rule_oif(&r, "eth0");
  rule_add_or_die(&r);
  e = get_table(rt, 0, -1, eth0_ifx, &t, NULL);
  CHECK(e == 0 && t != 0, "oif eth0: %s gateway %#x", nl_errname(e), t);
  e = get_table(rt, 0, -1, 0, &t, NULL);
  CHECK(e == -ENETUNREACH, "no oif: %s", nl_errname(e));
  rule_del_prio(rt, AF_INET, 100);
  // No rule: an oif makes the destination on-link, without a gateway.
  e = get_table(rt, 0, -1, eth0_ifx, &t, NULL);
  CHECK(e == 0 && t == 0, "oif eth0, no rule: %s gateway %#x", nl_errname(e), t);
  PARITY_DONE();
}
