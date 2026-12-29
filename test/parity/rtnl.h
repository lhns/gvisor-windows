// Raw NETLINK_ROUTE helpers for the policy-routing parity cases (ADR 0082): a request
// builder, a send/receive/ack loop, and rule/route structs with their dump parsers. The
// cases speak the way Android's netd does (RouteController.cpp), without iproute2.
#ifndef RTNL_H
#define RTNL_H

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <linux/fib_rules.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "parity.h"

#define B(x) (1ull << (x))
#define RT_BUF (1 << 17)

typedef struct {
  char b[4096];
} nlm;

static uint32_t rt_seq;

static struct nlmsghdr *nlm_h(nlm *m) { return (struct nlmsghdr *)m->b; }

static void nlm_init(nlm *m, int type, int flags, const void *hdr, int hlen) {
  memset(m, 0, sizeof *m);
  struct nlmsghdr *h = nlm_h(m);
  h->nlmsg_type = type;
  h->nlmsg_flags = NLM_F_REQUEST | flags;
  h->nlmsg_len = NLMSG_LENGTH(hlen);
  memcpy(NLMSG_DATA(h), hdr, hlen);
}

static void nlm_attr(nlm *m, int type, const void *d, int len) {
  struct nlmsghdr *h = nlm_h(m);
  struct rtattr *r = (struct rtattr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
  r->rta_type = type;
  r->rta_len = RTA_LENGTH(len);
  if (len) memcpy(RTA_DATA(r), d, len);
  h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(r->rta_len);
}
static void nlm_u32(nlm *m, int type, uint32_t v) { nlm_attr(m, type, &v, 4); }
static void nlm_u8(nlm *m, int type, uint8_t v) { nlm_attr(m, type, &v, 1); }
static void nlm_str(nlm *m, int type, const char *s) { nlm_attr(m, type, s, strlen(s) + 1); }

static int rt_open(void) {
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0) {
    printf("netlink socket: errno %d (%s)\n", errno, strerror(errno));
    exit(1);
  }
  struct timeval tv = {10, 0};  // an unanswered request must fail the case, not hang it
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  return fd;
}

// rt_talk sends m and reads until the ack, an error or the end of a dump. Returns 0 or -errno;
// every message before that is appended to resp (cap bytes), *rlen = bytes stored.
static int rt_talk(int fd, nlm *m, char *resp, int cap, int *rlen) {
  struct nlmsghdr *h = nlm_h(m);
  h->nlmsg_seq = ++rt_seq;
  if ((h->nlmsg_flags & NLM_F_DUMP) != NLM_F_DUMP) h->nlmsg_flags |= NLM_F_ACK;
  int used = 0;
  if (rlen) *rlen = 0;
  if (send(fd, h, h->nlmsg_len, 0) < 0) return -errno;
  static char buf[RT_BUF];
  for (;;) {
    int n = recv(fd, buf, sizeof buf, 0);
    if (n < 0) return -errno;
    for (struct nlmsghdr *r = (struct nlmsghdr *)buf; NLMSG_OK(r, n); r = NLMSG_NEXT(r, n)) {
      if (r->nlmsg_type == NLMSG_DONE || r->nlmsg_type == NLMSG_ERROR) {
        if (rlen) *rlen = used;
        return r->nlmsg_type == NLMSG_ERROR ? ((struct nlmsgerr *)NLMSG_DATA(r))->error : 0;
      }
      if (resp && used + (int)NLMSG_ALIGN(r->nlmsg_len) <= cap) {
        memcpy(resp + used, r, r->nlmsg_len);
        used += NLMSG_ALIGN(r->nlmsg_len);
      }
    }
  }
}

static struct nlmsghdr *nl_nth(char *buf, int len, int *off) {
  if (*off + (int)sizeof(struct nlmsghdr) > len) return NULL;
  struct nlmsghdr *h = (struct nlmsghdr *)(buf + *off);
  if (h->nlmsg_len < sizeof *h || *off + (int)h->nlmsg_len > len) return NULL;
  *off += NLMSG_ALIGN(h->nlmsg_len);
  return h;
}

static void nl_attrs(struct rtattr **tb, int max, void *start, int len) {
  memset(tb, 0, sizeof(*tb) * (max + 1));
  for (struct rtattr *a = start; RTA_OK(a, len); a = RTA_NEXT(a, len))
    if (a->rta_type <= max) tb[a->rta_type] = a;
}

static const char *nl_errname(int e) { return e == 0 ? "ok" : strerror(-e); }

// ---- FIB rules (fib_rules.h) ----

typedef struct {
  int family, action;
  uint8_t dst_len, src_len, tos, proto;
  uint32_t flags, table, prio, mark, mask, go, uid0, uid1, suppress;
  uint64_t seen;  // B(FRA_x): attribute present
  char iif[IFNAMSIZ], oif[IFNAMSIZ];
  uint8_t src[16], dst[16];
} rrule;

static rrule rule_new(int family, int action) {
  rrule r;
  memset(&r, 0, sizeof r);
  r.family = family;
  r.action = action;
  return r;
}
static rrule *rule_prio(rrule *r, uint32_t p) { r->prio = p; r->seen |= B(FRA_PRIORITY); return r; }
static rrule *rule_table(rrule *r, uint32_t t) { r->table = t; r->seen |= B(FRA_TABLE); return r; }
static rrule *rule_mark(rrule *r, uint32_t m, uint32_t mask) {
  r->mark = m; r->mask = mask; r->seen |= B(FRA_FWMARK) | B(FRA_FWMASK);
  return r;
}
static rrule *rule_iif(rrule *r, const char *n) { snprintf(r->iif, IFNAMSIZ, "%s", n); r->seen |= B(FRA_IIFNAME); return r; }
static rrule *rule_oif(rrule *r, const char *n) { snprintf(r->oif, IFNAMSIZ, "%s", n); r->seen |= B(FRA_OIFNAME); return r; }
static rrule *rule_uid(rrule *r, uint32_t a, uint32_t b) { r->uid0 = a; r->uid1 = b; r->seen |= B(FRA_UID_RANGE); return r; }
static rrule *rule_goto(rrule *r, uint32_t t) { r->go = t; r->seen |= B(FRA_GOTO); return r; }
static rrule *rule_suppress(rrule *r, uint32_t n) { r->suppress = n; r->seen |= B(FRA_SUPPRESS_PREFIXLEN); return r; }

// One-call constructors for the common shapes.
static rrule rule_tbl(int family, uint32_t prio, uint32_t table) {
  rrule r = rule_new(family, FR_ACT_TO_TBL);
  rule_prio(&r, prio);
  rule_table(&r, table);
  return r;
}

static void rule_build(nlm *m, int cmd, int flags, const rrule *r) {
  struct fib_rule_hdr f;
  memset(&f, 0, sizeof f);
  f.family = r->family;
  f.dst_len = r->dst_len;
  f.src_len = r->src_len;
  f.tos = r->tos;
  f.table = r->table < 256 ? r->table : 0;
  f.action = r->action;
  f.flags = r->flags;
  nlm_init(m, cmd, flags, &f, sizeof f);
  int alen = r->family == AF_INET6 ? 16 : 4;
  if (r->seen & B(FRA_TABLE)) nlm_u32(m, FRA_TABLE, r->table);
  if (r->seen & B(FRA_PRIORITY)) nlm_u32(m, FRA_PRIORITY, r->prio);
  if (r->seen & B(FRA_FWMARK)) nlm_u32(m, FRA_FWMARK, r->mark);
  if (r->seen & B(FRA_FWMASK)) nlm_u32(m, FRA_FWMASK, r->mask);
  if (r->seen & B(FRA_GOTO)) nlm_u32(m, FRA_GOTO, r->go);
  if (r->seen & B(FRA_IIFNAME)) nlm_str(m, FRA_IIFNAME, r->iif);
  if (r->seen & B(FRA_OIFNAME)) nlm_str(m, FRA_OIFNAME, r->oif);
  if (r->seen & B(FRA_UID_RANGE)) {
    struct fib_rule_uid_range u = {r->uid0, r->uid1};
    nlm_attr(m, FRA_UID_RANGE, &u, sizeof u);
  }
  if (r->seen & B(FRA_SRC)) nlm_attr(m, FRA_SRC, r->src, alen);
  if (r->seen & B(FRA_DST)) nlm_attr(m, FRA_DST, r->dst, alen);
  if (r->seen & B(FRA_PROTOCOL)) nlm_u8(m, FRA_PROTOCOL, r->proto);
  if (r->seen & B(FRA_SUPPRESS_PREFIXLEN)) nlm_u32(m, FRA_SUPPRESS_PREFIXLEN, r->suppress);
}

static int rule_op(int fd, int cmd, int flags, const rrule *r) {
  nlm m;
  rule_build(&m, cmd, flags, r);
  return rt_talk(fd, &m, NULL, 0, NULL);
}
#define RULE_ADD(fd, r) rule_op(fd, RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, r)
#define RULE_DEL(fd, r) rule_op(fd, RTM_DELRULE, 0, r)

static void rule_parse(struct nlmsghdr *h, rrule *r) {
  struct fib_rule_hdr *f = NLMSG_DATA(h);
  struct rtattr *tb[FRA_MAX + 1];
  nl_attrs(tb, FRA_MAX, (char *)f + NLMSG_ALIGN(sizeof *f), h->nlmsg_len - NLMSG_LENGTH(sizeof *f));
  memset(r, 0, sizeof *r);
  r->family = f->family;
  r->action = f->action;
  r->dst_len = f->dst_len;
  r->src_len = f->src_len;
  r->tos = f->tos;
  r->flags = f->flags;
  r->table = f->table;
  for (int t = 1; t <= FRA_MAX; t++) {
    struct rtattr *a = tb[t];
    if (!a) continue;
    r->seen |= B(t);
    int len = RTA_PAYLOAD(a);
    switch (t) {
      case FRA_TABLE: r->table = *(uint32_t *)RTA_DATA(a); break;
      case FRA_PRIORITY: r->prio = *(uint32_t *)RTA_DATA(a); break;
      case FRA_FWMARK: r->mark = *(uint32_t *)RTA_DATA(a); break;
      case FRA_FWMASK: r->mask = *(uint32_t *)RTA_DATA(a); break;
      case FRA_SUPPRESS_PREFIXLEN: r->suppress = *(uint32_t *)RTA_DATA(a); break;
      case FRA_GOTO: r->go = *(uint32_t *)RTA_DATA(a); break;
      case FRA_PROTOCOL: r->proto = *(uint8_t *)RTA_DATA(a); break;
      case FRA_IIFNAME: snprintf(r->iif, IFNAMSIZ, "%.*s", len, (char *)RTA_DATA(a)); break;
      case FRA_OIFNAME: snprintf(r->oif, IFNAMSIZ, "%.*s", len, (char *)RTA_DATA(a)); break;
      case FRA_UID_RANGE:
        if (len >= 8) { r->uid0 = ((uint32_t *)RTA_DATA(a))[0]; r->uid1 = ((uint32_t *)RTA_DATA(a))[1]; }
        break;
      case FRA_SRC: memcpy(r->src, RTA_DATA(a), len > 16 ? 16 : len); break;
      case FRA_DST: memcpy(r->dst, RTA_DATA(a), len > 16 ? 16 : len); break;
    }
  }
}

static void rule_print(const rrule *r) {
  printf("  fam %d act %d hdr(dst %d src %d tos %d flags %#x) prio %u table %u mark %#x/%#x goto %u uid %u-%u"
         " iif '%s' oif '%s' proto %d seen %#llx\n",
         r->family, r->action, r->dst_len, r->src_len, r->tos, r->flags,
         (r->seen & B(FRA_PRIORITY)) ? r->prio : 0xffffffffu, r->table, r->mark, r->mask, r->go, r->uid0, r->uid1,
         r->iif, r->oif, r->proto, (unsigned long long)r->seen);
}

static void rule_del_prio(int fd, int family, uint32_t prio) {
  rrule d = rule_new(family, 0);
  rule_prio(&d, prio);
  int e = RULE_DEL(fd, &d);
  CHECK(e == 0, "DELRULE prio %u: %s", prio, nl_errname(e));
}

// rule_dump: RTM_GETRULE dump of family (AF_UNSPEC: all families). Returns the count, or -errno.
static int rule_dump(int fd, int family, rrule *out, int max) {
  struct fib_rule_hdr f;
  memset(&f, 0, sizeof f);
  f.family = family;
  nlm m;
  nlm_init(&m, RTM_GETRULE, NLM_F_DUMP, &f, sizeof f);
  static char buf[RT_BUF];
  int len, e = rt_talk(fd, &m, buf, sizeof buf, &len);
  if (e) return e;
  int n = 0, off = 0;
  struct nlmsghdr *h;
  while ((h = nl_nth(buf, len, &off))) {
    if (h->nlmsg_type != RTM_NEWRULE) continue;
    if (n < max) rule_parse(h, &out[n]);
    n++;
  }
  return n > max ? max : n;
}

// rule_flush_echo is netd's flushRules: dump the family's rules and delete every one with a
// nonzero priority by sending the dumped message back verbatim as RTM_DELRULE. Returns the
// number of rules deleted, or -errno of the first failure.
static int rule_flush_echo(int fd, int family) {
  struct fib_rule_hdr f;
  memset(&f, 0, sizeof f);
  f.family = family;
  nlm m;
  nlm_init(&m, RTM_GETRULE, NLM_F_DUMP, &f, sizeof f);
  static char buf[RT_BUF];
  int len, e = rt_talk(fd, &m, buf, sizeof buf, &len);
  if (e) return e;
  int off = 0, deleted = 0;
  struct nlmsghdr *h;
  while ((h = nl_nth(buf, len, &off))) {
    if (h->nlmsg_type != RTM_NEWRULE) continue;
    rrule r;
    rule_parse(h, &r);
    if (r.prio == 0) continue;
    nlm d;
    if (h->nlmsg_len > sizeof d.b) return -EMSGSIZE;
    memset(&d, 0, sizeof d);
    memcpy(d.b, h, h->nlmsg_len);
    nlm_h(&d)->nlmsg_type = RTM_DELRULE;
    nlm_h(&d)->nlmsg_flags = NLM_F_REQUEST;
    e = rt_talk(fd, &d, NULL, 0, NULL);
    if (e) {
      printf("echo DELRULE prio %u: %s\n", r.prio, nl_errname(e));
      return e;
    }
    deleted++;
  }
  return deleted;
}

// ---- routes ----

typedef struct {
  int family;
  uint8_t dst_len, src_len, tos, proto, scope, type;
  uint32_t flags, table, prio, oif, mark, uid;
  int has_hdr_table;  // parse: rtm_table was nonzero
  uint8_t hdr_table, pref;
  uint64_t seen;  // B(RTA_x)
  uint8_t dst[16], gw[16], prefsrc[16];
} rroute;

static rroute route_new(int family, int type) {
  rroute r;
  memset(&r, 0, sizeof r);
  r.family = family;
  r.type = type;
  r.proto = RTPROT_STATIC;
  return r;
}
static int addr_len(int family) { return family == AF_INET6 ? 16 : 4; }
static rroute *route_dst(rroute *r, const char *a, int plen) {
  inet_pton(r->family, a, r->dst);
  r->dst_len = plen;
  if (plen) r->seen |= B(RTA_DST);
  return r;
}
static rroute *route_gw(rroute *r, const char *a) { inet_pton(r->family, a, r->gw); r->seen |= B(RTA_GATEWAY); return r; }
static rroute *route_oif(rroute *r, uint32_t i) { r->oif = i; r->seen |= B(RTA_OIF); return r; }
static rroute *route_table(rroute *r, uint32_t t) { r->table = t; r->seen |= B(RTA_TABLE); return r; }
static rroute *route_prio(rroute *r, uint32_t p) { r->prio = p; r->seen |= B(RTA_PRIORITY); return r; }
static rroute *route_prefsrc(rroute *r, const void *a) { memcpy(r->prefsrc, a, 16); r->seen |= B(RTA_PREFSRC); return r; }

static void route_build(nlm *m, int cmd, int flags, const rroute *r) {
  struct rtmsg rm;
  memset(&rm, 0, sizeof rm);
  rm.rtm_family = r->family;
  rm.rtm_dst_len = r->dst_len;
  rm.rtm_src_len = r->src_len;
  rm.rtm_tos = r->tos;
  rm.rtm_table = r->table < 256 ? r->table : RT_TABLE_UNSPEC;
  rm.rtm_protocol = r->proto;
  rm.rtm_scope = r->scope;
  rm.rtm_type = r->type;
  rm.rtm_flags = r->flags;
  nlm_init(m, cmd, flags, &rm, sizeof rm);
  int al = addr_len(r->family);
  if (r->seen & B(RTA_DST)) nlm_attr(m, RTA_DST, r->dst, al);
  if (r->seen & B(RTA_GATEWAY)) nlm_attr(m, RTA_GATEWAY, r->gw, al);
  if (r->seen & B(RTA_PREFSRC)) nlm_attr(m, RTA_PREFSRC, r->prefsrc, al);
  if (r->seen & B(RTA_OIF)) nlm_u32(m, RTA_OIF, r->oif);
  if (r->seen & B(RTA_PRIORITY)) nlm_u32(m, RTA_PRIORITY, r->prio);
  if (r->seen & B(RTA_TABLE)) nlm_u32(m, RTA_TABLE, r->table);
  if (r->seen & B(RTA_MARK)) nlm_u32(m, RTA_MARK, r->mark);
  if (r->seen & B(RTA_UID)) nlm_u32(m, RTA_UID, r->uid);
}

static int route_add(int fd, const rroute *r) { nlm m; route_build(&m, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, r); return rt_talk(fd, &m, NULL, 0, NULL); }
static int route_add_flags(int fd, const rroute *r, int flags) { nlm m; route_build(&m, RTM_NEWROUTE, flags, r); return rt_talk(fd, &m, NULL, 0, NULL); }
// route_del matches by table, prefix, and the given gateway/oif/priority; any scope.
static int route_del(int fd, const rroute *r) {
  rroute d = *r;
  d.scope = RT_SCOPE_NOWHERE;
  nlm m;
  route_build(&m, RTM_DELROUTE, 0, &d);
  return rt_talk(fd, &m, NULL, 0, NULL);
}

static void route_parse(struct nlmsghdr *h, rroute *r) {
  struct rtmsg *rm = NLMSG_DATA(h);
  struct rtattr *tb[RTA_MAX + 1];
  nl_attrs(tb, RTA_MAX, (char *)rm + NLMSG_ALIGN(sizeof *rm), h->nlmsg_len - NLMSG_LENGTH(sizeof *rm));
  memset(r, 0, sizeof *r);
  r->family = rm->rtm_family;
  r->dst_len = rm->rtm_dst_len;
  r->src_len = rm->rtm_src_len;
  r->tos = rm->rtm_tos;
  r->proto = rm->rtm_protocol;
  r->scope = rm->rtm_scope;
  r->type = rm->rtm_type;
  r->flags = rm->rtm_flags;
  r->hdr_table = rm->rtm_table;
  r->table = rm->rtm_table;
  for (int t = 1; t <= RTA_MAX; t++) {
    struct rtattr *a = tb[t];
    if (!a) continue;
    r->seen |= B(t);
    int len = RTA_PAYLOAD(a);
    switch (t) {
      case RTA_TABLE: r->table = *(uint32_t *)RTA_DATA(a); break;
      case RTA_PRIORITY: r->prio = *(uint32_t *)RTA_DATA(a); break;
      case RTA_OIF: r->oif = *(uint32_t *)RTA_DATA(a); break;
      case RTA_PREF: r->pref = *(uint8_t *)RTA_DATA(a); break;
      case RTA_DST: memcpy(r->dst, RTA_DATA(a), len > 16 ? 16 : len); break;
      case RTA_GATEWAY: memcpy(r->gw, RTA_DATA(a), len > 16 ? 16 : len); break;
      case RTA_PREFSRC: memcpy(r->prefsrc, RTA_DATA(a), len > 16 ? 16 : len); break;
    }
  }
}

static void route_print(const rroute *r) {
  char d[64] = "-", g[64] = "-", s[64] = "-";
  if (r->seen & B(RTA_DST)) inet_ntop(r->family, r->dst, d, sizeof d);
  if (r->seen & B(RTA_GATEWAY)) inet_ntop(r->family, r->gw, g, sizeof g);
  if (r->seen & B(RTA_PREFSRC)) inet_ntop(r->family, r->prefsrc, s, sizeof s);
  printf("  fam %d %s/%d type %d proto %d scope %d table %u(hdr %d) prio %u oif %u via %s src %s flags %#x pref %d seen %#llx\n",
         r->family, d, r->dst_len, r->type, r->proto, r->scope, r->table, r->hdr_table, r->prio, r->oif, g, s,
         r->flags, r->pref, (unsigned long long)r->seen);
}

// route_dump: all routes of a family, every table. Returns the count, or -errno.
static int route_dump(int fd, int family, rroute *out, int max) {
  struct rtmsg rm;
  memset(&rm, 0, sizeof rm);
  rm.rtm_family = family;
  nlm m;
  nlm_init(&m, RTM_GETROUTE, NLM_F_DUMP, &rm, sizeof rm);
  static char buf[RT_BUF];
  int len, e = rt_talk(fd, &m, buf, sizeof buf, &len);
  if (e) return e;
  int n = 0, off = 0;
  struct nlmsghdr *h;
  while ((h = nl_nth(buf, len, &off))) {
    if (h->nlmsg_type != RTM_NEWROUTE) continue;
    if (n < max) route_parse(h, &out[n]);
    n++;
  }
  return n > max ? max : n;
}

// route_find: first dumped route matching table, prefix and type (type < 0: any).
static rroute *route_find(rroute *v, int n, uint32_t table, const char *dst, int plen, int type) {
  for (int i = 0; i < n; i++) {
    rroute *r = &v[i];
    uint8_t want[16];
    if (r->table != table || r->dst_len != plen || (type >= 0 && r->type != type)) continue;
    memset(want, 0, sizeof want);
    if (dst) inet_pton(r->family, dst, want);
    if (memcmp(want, r->dst, addr_len(r->family)) == 0) return r;
  }
  return NULL;
}

static void rt_dump_print(int fd, int family) {
  static rroute v[256];
  int n = route_dump(fd, family, v, 256);
  printf("routes family %d: %d\n", family, n);
  for (int i = 0; i < n; i++) route_print(&v[i]);
}

// eth0 of the container: its ifindex and IPv4 address, from the netlink dump.
static int eth0_index(void) {
  int i = if_nametoindex("eth0");
  // The Windows legs run with network=none (lo only): nothing to test there.
  if (!i) SKIP("no eth0");
  return i;
}

// eth0's IPv4 address (network order).
static uint32_t eth0_ipv4(void) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq ifr;
  memset(&ifr, 0, sizeof ifr);
  strcpy(ifr.ifr_name, "eth0");
  if (ioctl(s, SIOCGIFADDR, &ifr) < 0) {
    printf("SIOCGIFADDR: errno %d\n", errno);
    exit(1);
  }
  close(s);
  return ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr.s_addr;
}

#endif
