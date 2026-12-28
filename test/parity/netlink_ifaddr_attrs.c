#define _GNU_SOURCE
// Attributes of RTM_NEWADDR messages (net/ipv4/devinet.c inet_fill_ifaddr, net/ipv6/addrconf.c
// inet6_fill_ifaddr), in dumps and in multicast events, as Android's RtNetlinkAddressMessage.parse
// needs them: ifa_flags with IFA_F_PERMANENT, IFA_FLAGS (u32, the same low byte), IFA_CACHEINFO
// with infinite lifetimes, IFA_LOCAL/IFA_ADDRESS/IFA_LABEL/IFA_BROADCAST for IPv4, only
// IFA_ADDRESS (no LOCAL, no LABEL) for IPv6. Addresses set by SIOCSIFADDR and by RTM_NEWADDR.
// Runs on a dummy link in a fresh netns.
#include <arpa/inet.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

#define DEV "dum0"
#define FOREVER 0xffffffffu

static int link_op(int create, const char *name) {
  int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (s < 0) return -errno;
  struct {
    struct nlmsghdr h;
    struct ifinfomsg i;
    char a[128];
  } m;
  memset(&m, 0, sizeof m);
  m.h.nlmsg_type = create ? RTM_NEWLINK : RTM_DELLINK;
  m.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (create ? NLM_F_CREATE | NLM_F_EXCL : 0);
  m.i.ifi_family = AF_UNSPEC;
  char *p = m.a;
  struct rtattr *r = (struct rtattr *)p;
  r->rta_type = IFLA_IFNAME;
  r->rta_len = RTA_LENGTH(strlen(name) + 1);
  strcpy(RTA_DATA(r), name);
  p += RTA_ALIGN(r->rta_len);
  if (create) {
    struct rtattr *li = (struct rtattr *)p;
    li->rta_type = IFLA_LINKINFO;
    struct rtattr *k = (struct rtattr *)RTA_DATA(li);
    k->rta_type = IFLA_INFO_KIND;
    k->rta_len = RTA_LENGTH(6);
    strcpy(RTA_DATA(k), "dummy");
    li->rta_len = RTA_LENGTH(RTA_ALIGN(k->rta_len));
    p += RTA_ALIGN(li->rta_len);
  }
  m.h.nlmsg_len = NLMSG_LENGTH(sizeof m.i) + (p - m.a);
  int rc = 0;
  if (send(s, &m, m.h.nlmsg_len, 0) < 0) {
    rc = -errno;
  } else {
    char buf[512];
    int n = recv(s, buf, sizeof buf, 0);
    struct nlmsghdr *h = (struct nlmsghdr *)buf;
    rc = (n >= (int)sizeof *h && h->nlmsg_type == NLMSG_ERROR) ? ((struct nlmsgerr *)NLMSG_DATA(h))->error : -EIO;
  }
  close(s);
  return rc;
}

typedef struct {
  int type, family, plen, ifindex;
  unsigned ifa_flags;
  int has_flags;
  uint32_t flags;
  int has_cache;
  uint32_t prefered, valid;
  int has_local, has_address, has_label, has_brd;
  uint8_t addr[16], local[16], brd[4];
  char label[IFNAMSIZ + 1];
} item;

#define MAXI 64

static void parse(struct nlmsghdr *h, item *it) {
  memset(it, 0, sizeof *it);
  it->type = h->nlmsg_type;
  struct ifaddrmsg *m = NLMSG_DATA(h);
  it->family = m->ifa_family;
  it->plen = m->ifa_prefixlen;
  it->ifindex = m->ifa_index;
  it->ifa_flags = m->ifa_flags;
  int alen = m->ifa_family == AF_INET ? 4 : 16;
  struct rtattr *ra = IFA_RTA(m);
  int len = IFA_PAYLOAD(h);
  for (; RTA_OK(ra, len); ra = RTA_NEXT(ra, len)) {
    switch (ra->rta_type) {
      case IFA_ADDRESS:
        it->has_address = 1;
        memcpy(it->addr, RTA_DATA(ra), alen);
        break;
      case IFA_LOCAL:
        it->has_local = 1;
        memcpy(it->local, RTA_DATA(ra), alen);
        break;
      case IFA_LABEL:
        it->has_label = 1;
        snprintf(it->label, sizeof it->label, "%.*s", (int)RTA_PAYLOAD(ra), (char *)RTA_DATA(ra));
        break;
      case IFA_BROADCAST:
        it->has_brd = 1;
        memcpy(it->brd, RTA_DATA(ra), 4);
        break;
      case IFA_FLAGS:
        it->has_flags = 1;
        memcpy(&it->flags, RTA_DATA(ra), 4);
        break;
      case IFA_CACHEINFO: {
        struct ifa_cacheinfo ci;
        if (RTA_PAYLOAD(ra) >= sizeof ci) {
          memcpy(&ci, RTA_DATA(ra), sizeof ci);
          it->has_cache = 1;
          it->prefered = ci.ifa_prefered;
          it->valid = ci.ifa_valid;
        }
        break;
      }
    }
  }
}

static int dump(int family, item *out) {
  int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  struct {
    struct nlmsghdr h;
    struct rtgenmsg g;
  } req;
  memset(&req, 0, sizeof req);
  req.h.nlmsg_len = sizeof req;
  req.h.nlmsg_type = RTM_GETADDR;
  req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  req.g.rtgen_family = family;
  CHECK_OK(send(s, &req, sizeof req, 0));
  int n = 0, done = 0;
  while (!done) {
    char buf[8192];
    int r = recv(s, buf, sizeof buf, 0);
    if (r <= 0) break;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, r); h = NLMSG_NEXT(h, r)) {
      if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
        done = 1;
        break;
      }
      if (n < MAXI) parse(h, &out[n++]);
    }
  }
  close(s);
  return n;
}

static int events_open(void) {
  int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
  struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR};
  CHECK_OK(bind(s, (struct sockaddr *)&a, sizeof a));
  return s;
}

static int events(int s, item *out) {
  int n = 0;
  for (;;) {
    char buf[8192];
    int r = recv(s, buf, sizeof buf, MSG_DONTWAIT);
    if (r <= 0) break;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, r); h = NLMSG_NEXT(h, r))
      if ((h->nlmsg_type == RTM_NEWADDR || h->nlmsg_type == RTM_DELADDR) && n < MAXI) parse(h, &out[n++]);
  }
  return n;
}

// The RTM_NEWADDR for the address (IFA_ADDRESS bytes) in list, or NULL.
static item *find(item *l, int n, int type, int family, const void *addr) {
  int len = family == AF_INET ? 4 : 16;
  for (int i = 0; i < n; i++)
    if (l[i].type == type && l[i].family == family && l[i].has_address && !memcmp(l[i].addr, addr, len))
      return &l[i];
  return NULL;
}

static int add_addr(int family, const void *addr, int plen, const void *brd, int idx) {
  int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  struct {
    struct nlmsghdr h;
    struct ifaddrmsg a;
    char attrs[128];
  } m;
  memset(&m, 0, sizeof m);
  m.h.nlmsg_type = RTM_NEWADDR;
  m.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  m.a.ifa_family = family;
  m.a.ifa_prefixlen = plen;
  m.a.ifa_index = idx;
  int alen = family == AF_INET ? 4 : 16;
  char *p = m.attrs;
  int types[3] = {IFA_LOCAL, IFA_ADDRESS, IFA_BROADCAST};
  for (int i = 0; i < 3; i++) {
    if (family == AF_INET6 && i != 1) continue;
    if (i == 2 && !brd) continue;
    struct rtattr *r = (struct rtattr *)p;
    r->rta_type = types[i];
    r->rta_len = RTA_LENGTH(alen);
    memcpy(RTA_DATA(r), i == 2 ? brd : addr, alen);
    p += RTA_ALIGN(r->rta_len);
  }
  m.h.nlmsg_len = NLMSG_LENGTH(sizeof m.a) + (p - m.attrs);
  int rc = 0;
  if (send(s, &m, m.h.nlmsg_len, 0) < 0) {
    rc = -errno;
  } else {
    char buf[512];
    int n = recv(s, buf, sizeof buf, 0);
    struct nlmsghdr *h = (struct nlmsghdr *)buf;
    rc = (n >= (int)sizeof *h && h->nlmsg_type == NLMSG_ERROR) ? ((struct nlmsgerr *)NLMSG_DATA(h))->error : -EIO;
  }
  close(s);
  return rc;
}

static void common(const char *where, item *it, int family, const void *addr) {
  int len = family == AF_INET ? 4 : 16;
  CHECK(it->ifa_flags & IFA_F_PERMANENT, "%s: ifa_flags %#x lacks IFA_F_PERMANENT", where, it->ifa_flags);
  CHECK(it->has_flags, "%s: no IFA_FLAGS", where);
  CHECK(it->has_flags && (it->flags & 0xff) == it->ifa_flags, "%s: IFA_FLAGS %#x vs ifa_flags %#x", where,
        it->flags, it->ifa_flags);
  CHECK(it->has_cache && it->prefered == FOREVER && it->valid == FOREVER,
        "%s: IFA_CACHEINFO has %d prefered %#x valid %#x", where, it->has_cache, it->prefered, it->valid);
  CHECK(it->has_address && !memcmp(it->addr, addr, len), "%s: IFA_ADDRESS", where);
}

static void check_v4(const char *where, item *it, const uint8_t *addr, const uint8_t *brd) {
  char w[96];
  snprintf(w, sizeof w, "%s", where);
  CHECK(it != NULL, "%s: message missing", where);
  if (!it) return;
  common(w, it, AF_INET, addr);
  CHECK(it->ifa_flags == IFA_F_PERMANENT, "%s: ifa_flags %#x want %#x", where, it->ifa_flags, IFA_F_PERMANENT);
  CHECK(it->has_local && !memcmp(it->local, addr, 4), "%s: IFA_LOCAL", where);
  CHECK(it->has_label && !strcmp(it->label, DEV), "%s: IFA_LABEL '%s'", where, it->label);
  CHECK(it->has_brd && !memcmp(it->brd, brd, 4), "%s: IFA_BROADCAST present %d", where, it->has_brd);
}

static void body(void) {
  CHECK_OK(unshare(CLONE_NEWNET));
  int rc = link_op(1, DEV);
  if (rc < 0) {
    printf("SKIP: creating a dummy link failed (%s)\n", strerror(-rc));
    fflush(stdout);
    _exit(77);
  }
  int s4 = socket(AF_INET, SOCK_DGRAM, 0);
  int idx = if_nametoindex(DEV);
  CHECK(idx > 0, "if_nametoindex");
  struct ifreq r;
  memset(&r, 0, sizeof r);
  snprintf(r.ifr_name, IFNAMSIZ, "%s", DEV);
  CHECK_OK(ioctl(s4, SIOCGIFFLAGS, &r));
  r.ifr_flags |= IFF_UP;
  CHECK_OK(ioctl(s4, SIOCSIFFLAGS, &r));

  int ev = events_open();
  item e[MAXI], d[MAXI];
  events(ev, e);

  // IPv4 by SIOCSIFADDR: the kernel fills in the broadcast address.
  uint8_t a1[4] = {172, 17, 0, 2}, b1[4] = {172, 17, 255, 255};
  struct sockaddr_in *sin = (struct sockaddr_in *)&r.ifr_addr;
  sin->sin_family = AF_INET;
  memcpy(&sin->sin_addr, a1, 4);
  CHECK_OK(ioctl(s4, SIOCSIFADDR, &r));
  int n = events(ev, e);
  check_v4("ioctl event", find(e, n, RTM_NEWADDR, AF_INET, a1), a1, b1);
  n = dump(AF_INET, d);
  check_v4("ioctl dump", find(d, n, RTM_NEWADDR, AF_INET, a1), a1, b1);

  // IPv4 by RTM_NEWADDR with an explicit broadcast address.
  uint8_t a2[4] = {192, 168, 5, 1}, b2[4] = {192, 168, 5, 255};
  CHECK(add_addr(AF_INET, a2, 24, b2, idx) == 0, "RTM_NEWADDR 192.168.5.1/24");
  n = events(ev, e);
  check_v4("netlink event", find(e, n, RTM_NEWADDR, AF_INET, a2), a2, b2);
  n = dump(AF_INET, d);
  check_v4("netlink dump", find(d, n, RTM_NEWADDR, AF_INET, a2), a2, b2);

  // IPv6 by RTM_NEWADDR: IFA_ADDRESS only, no IFA_LOCAL, no IFA_LABEL.
  uint8_t a6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  CHECK(add_addr(AF_INET6, a6, 64, NULL, idx) == 0, "RTM_NEWADDR 2001:db8::1/64");
  n = events(ev, e);
  item *it = find(e, n, RTM_NEWADDR, AF_INET6, a6);
  CHECK(it != NULL, "ipv6 event missing");
  if (it) {
    common("ipv6 event", it, AF_INET6, a6);
    CHECK(!it->has_local && !it->has_label && !it->has_brd, "ipv6 event: LOCAL %d LABEL %d BROADCAST %d", it->has_local,
          it->has_label, it->has_brd);
  }
  n = dump(AF_INET6, d);
  it = find(d, n, RTM_NEWADDR, AF_INET6, a6);
  CHECK(it != NULL, "ipv6 dump missing");
  if (it) {
    common("ipv6 dump", it, AF_INET6, a6);
    CHECK(!it->has_local && !it->has_label && !it->has_brd, "ipv6 dump: LOCAL %d LABEL %d BROADCAST %d", it->has_local,
          it->has_label, it->has_brd);
  }

  // RTM_DELADDR events carry the same attributes.
  events(ev, e);
  struct {
    struct nlmsghdr h;
    struct ifaddrmsg a;
    struct rtattr r;
    uint8_t v[4];
  } del;
  memset(&del, 0, sizeof del);
  del.h.nlmsg_len = sizeof del;
  del.h.nlmsg_type = RTM_DELADDR;
  del.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  del.a.ifa_family = AF_INET;
  del.a.ifa_prefixlen = 24;
  del.a.ifa_index = idx;
  del.r.rta_type = IFA_LOCAL;
  del.r.rta_len = RTA_LENGTH(4);
  memcpy(del.v, a2, 4);
  int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  CHECK_OK(send(s, &del, sizeof del, 0));
  char ack[256];
  CHECK_OK(recv(s, ack, sizeof ack, 0));
  close(s);
  n = events(ev, e);
  check_v4("deladdr event", find(e, n, RTM_DELADDR, AF_INET, a2), a2, b2);

  CHECK_OK(link_op(0, DEV));
}

int main(void) {
  pid_t pid = fork();
  if (pid == 0) {
    body();
    fflush(stdout);
    _exit(parity_failed);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  if (WIFEXITED(st) && WEXITSTATUS(st) == 77) SKIP("dummy links unavailable");
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "fresh-netns child status %#x", st);
  PARITY_DONE();
}
