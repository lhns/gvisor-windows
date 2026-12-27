#define _GNU_SOURCE
// SIOCSIFADDR / SIOCSIFNETMASK on an AF_INET socket (net/ipv4/devinet.c devinet_ioctl), as Android's
// libnetutils ifc_set_addr / ifc_set_prefixLength do. Setting the address replaces the interface's
// primary address with the classful default prefix (the same address again is a no-op), setting the
// netmask changes that address's prefix; the prefix route follows, RTM_NEWADDR/DELADDR and
// RTM_NEWROUTE/DELROUTE are multicast, CAP_NET_ADMIN is needed before the device is looked up.
// Runs on a dummy link in a fresh netns.
#include <arpa/inet.h>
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

static int s4;

static uint32_t ip(const char *a) {
  struct in_addr x;
  inet_pton(AF_INET, a, &x);
  return x.s_addr;
}

static void fill(struct ifreq *r, const char *dev, const char *a) {
  memset(r, 0, sizeof *r);
  snprintf(r->ifr_name, IFNAMSIZ, "%s", dev);
  struct sockaddr_in *s = (struct sockaddr_in *)&r->ifr_addr;
  s->sin_family = AF_INET;
  if (a) s->sin_addr.s_addr = ip(a);
}

// ioctl req with address a; returns 0 or -1.
static int set(int fd, int req, const char *dev, const char *a) {
  struct ifreq r;
  fill(&r, dev, a);
  return ioctl(fd, req, &r);
}

// ioctl req; on success the returned address as text.
static int get(int req, const char *dev, char *out) {
  struct ifreq r;
  fill(&r, dev, NULL);
  if (ioctl(s4, req, &r) < 0) return -1;
  struct sockaddr_in *s = (struct sockaddr_in *)&r.ifr_addr;
  inet_ntop(AF_INET, &s->sin_addr, out, 32);
  return 0;
}

static void expect_get(int req, const char *what, const char *want) {
  char b[32] = "";
  int rc = get(req, DEV, b);
  CHECK(rc == 0 && !strcmp(b, want), "%s: rc %d got %s want %s", what, rc, b, want);
}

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

// One IPv4 address or route, from a dump or from a multicast event.
typedef struct {
  int type;  // RTM_*
  uint32_t a;  // address (IFA_LOCAL) or route destination
  int plen;
  int table;  // routes
  int rtype;
  int ifindex;
} item;

#define MAXI 64

static void parse(struct nlmsghdr *h, item *it) {
  memset(it, 0, sizeof *it);
  it->type = h->nlmsg_type;
  struct rtattr *ra;
  int len;
  if (h->nlmsg_type == RTM_NEWADDR || h->nlmsg_type == RTM_DELADDR) {
    struct ifaddrmsg *m = NLMSG_DATA(h);
    it->plen = m->ifa_prefixlen;
    it->ifindex = m->ifa_index;
    it->rtype = m->ifa_family;
    ra = IFA_RTA(m);
    len = IFA_PAYLOAD(h);
    int have_local = 0;
    for (; RTA_OK(ra, len); ra = RTA_NEXT(ra, len)) {
      if (ra->rta_type == IFA_LOCAL) {
        memcpy(&it->a, RTA_DATA(ra), 4);
        have_local = 1;
      } else if (ra->rta_type == IFA_ADDRESS && !have_local) {
        memcpy(&it->a, RTA_DATA(ra), 4);
      }
    }
  } else {
    struct rtmsg *m = NLMSG_DATA(h);
    it->plen = m->rtm_dst_len;
    it->table = m->rtm_table;
    it->rtype = m->rtm_type;
    ra = RTM_RTA(m);
    len = RTM_PAYLOAD(h);
    for (; RTA_OK(ra, len); ra = RTA_NEXT(ra, len)) {
      if (ra->rta_type == RTA_DST) memcpy(&it->a, RTA_DATA(ra), 4);
      if (ra->rta_type == RTA_OIF) memcpy(&it->ifindex, RTA_DATA(ra), 4);
    }
  }
}

// Dumps IPv4 addresses (type RTM_GETADDR) or routes (RTM_GETROUTE) of family AF_INET.
static int dump(int type, item *out) {
  int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  struct {
    struct nlmsghdr h;
    struct rtgenmsg g;
  } req;
  memset(&req, 0, sizeof req);
  req.h.nlmsg_len = sizeof req;
  req.h.nlmsg_type = type;
  req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  req.g.rtgen_family = AF_INET;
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

// IPv4 addresses on ifindex idx: count, and the first.
static int addrs_on(int idx, item *first) {
  item all[MAXI];
  int n = dump(RTM_GETADDR, all), c = 0;
  for (int i = 0; i < n; i++)
    if (all[i].ifindex == idx) {
      if (!c && first) *first = all[i];
      c++;
    }
  return c;
}

static int has_route(int idx, const char *dst, int plen) {
  item all[MAXI];
  int n = dump(RTM_GETROUTE, all);
  for (int i = 0; i < n; i++)
    if (all[i].table == RT_TABLE_MAIN && all[i].rtype == RTN_UNICAST && all[i].ifindex == idx &&
        all[i].a == ip(dst) && all[i].plen == plen)
      return 1;
  return 0;
}

static int events_open(void) {
  int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
  struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE};
  CHECK_OK(bind(s, (struct sockaddr *)&a, sizeof a));
  return s;
}

// Everything queued on the event socket, IPv4 only.
static int events(int s, item *out) {
  int n = 0;
  for (;;) {
    char buf[8192];
    int r = recv(s, buf, sizeof buf, MSG_DONTWAIT);
    if (r <= 0) break;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, r); h = NLMSG_NEXT(h, r))
      if (n < MAXI) parse(h, &out[n++]);
  }
  return n;
}

static int saw_addr(item *ev, int n, int type, const char *a, int plen) {
  for (int i = 0; i < n; i++)
    if (ev[i].type == type && ev[i].a == ip(a) && ev[i].plen == plen) return 1;
  return 0;
}

static int saw_route(item *ev, int n, int type, const char *dst, int plen) {
  for (int i = 0; i < n; i++)
    if (ev[i].type == type && ev[i].table == RT_TABLE_MAIN && ev[i].rtype == RTN_UNICAST && ev[i].a == ip(dst) &&
        ev[i].plen == plen)
      return 1;
  return 0;
}

static void body(void) {
  CHECK_OK(unshare(CLONE_NEWNET));
  int rc = link_op(1, DEV);
  if (rc < 0) {
    printf("SKIP: creating a dummy link failed (%s)\n", strerror(-rc));
    fflush(stdout);
    _exit(77);
  }
  s4 = socket(AF_INET, SOCK_DGRAM, 0);
  int idx = if_nametoindex(DEV);
  CHECK(idx > 0, "if_nametoindex");

  // No address yet.
  char b[32];
  CHECK_ERRNO(get(SIOCGIFADDR, DEV, b), EADDRNOTAVAIL);
  CHECK_ERRNO(get(SIOCGIFNETMASK, DEV, b), EADDRNOTAVAIL);
  CHECK_ERRNO(set(s4, SIOCSIFNETMASK, DEV, "255.255.0.0"), EADDRNOTAVAIL);

  struct ifreq r;
  fill(&r, DEV, NULL);
  CHECK_OK(ioctl(s4, SIOCGIFFLAGS, &r));
  r.ifr_flags |= IFF_UP;
  CHECK_OK(ioctl(s4, SIOCSIFFLAGS, &r));

  int ev = events_open();
  item e[MAXI], first;

  // Errors: unknown device, multicast address, non-contiguous mask.
  CHECK_ERRNO(set(s4, SIOCSIFADDR, "nosuch0", "172.17.0.2"), ENODEV);
  CHECK_ERRNO(set(s4, SIOCSIFADDR, DEV, "224.0.0.1"), EINVAL);
  CHECK(addrs_on(idx, NULL) == 0, "failed requests left an address");

  // First address: the classful default prefix (class B here).
  CHECK_OK(set(s4, SIOCSIFADDR, DEV, "172.17.0.2"));
  expect_get(SIOCGIFADDR, "addr", "172.17.0.2");
  expect_get(SIOCGIFNETMASK, "mask", "255.255.0.0");
  expect_get(SIOCGIFBRDADDR, "brd", "172.17.255.255");
  CHECK(addrs_on(idx, &first) == 1 && first.a == ip("172.17.0.2") && first.plen == 16, "dump after set");
  CHECK(has_route(idx, "172.17.0.0", 16), "route 172.17.0.0/16");
  int n = events(ev, e);
  CHECK(saw_addr(e, n, RTM_NEWADDR, "172.17.0.2", 16), "RTM_NEWADDR 172.17.0.2/16 (%d events)", n);
  CHECK(saw_route(e, n, RTM_NEWROUTE, "172.17.0.0", 16), "RTM_NEWROUTE 172.17.0.0/16");

  // The netmask changes the prefix of that address; the route follows.
  CHECK_ERRNO(set(s4, SIOCSIFNETMASK, DEV, "255.0.255.0"), EINVAL);
  CHECK_OK(set(s4, SIOCSIFNETMASK, DEV, "255.255.255.0"));
  expect_get(SIOCGIFADDR, "addr after mask", "172.17.0.2");
  expect_get(SIOCGIFNETMASK, "mask after mask", "255.255.255.0");
  expect_get(SIOCGIFBRDADDR, "brd after mask", "172.17.0.255");
  CHECK(addrs_on(idx, &first) == 1 && first.a == ip("172.17.0.2") && first.plen == 24, "dump after mask");
  CHECK(has_route(idx, "172.17.0.0", 24), "route 172.17.0.0/24");
  CHECK(!has_route(idx, "172.17.0.0", 16), "route 172.17.0.0/16 gone");
  n = events(ev, e);
  CHECK(saw_addr(e, n, RTM_DELADDR, "172.17.0.2", 16), "RTM_DELADDR /16");
  CHECK(saw_addr(e, n, RTM_NEWADDR, "172.17.0.2", 24), "RTM_NEWADDR /24");
  CHECK(saw_route(e, n, RTM_DELROUTE, "172.17.0.0", 16), "RTM_DELROUTE /16");
  CHECK(saw_route(e, n, RTM_NEWROUTE, "172.17.0.0", 24), "RTM_NEWROUTE /24");

  // The same address again changes nothing: the /24 stays and nothing is announced.
  CHECK_OK(set(s4, SIOCSIFADDR, DEV, "172.17.0.2"));
  expect_get(SIOCGIFNETMASK, "mask after same addr", "255.255.255.0");
  n = events(ev, e);
  CHECK(n == 0, "same address announced %d events", n);

  // A different address replaces the primary one, with its own classful prefix (class A).
  CHECK_OK(set(s4, SIOCSIFADDR, DEV, "10.1.2.3"));
  expect_get(SIOCGIFADDR, "replaced addr", "10.1.2.3");
  expect_get(SIOCGIFNETMASK, "replaced mask", "255.0.0.0");
  CHECK(addrs_on(idx, &first) == 1 && first.a == ip("10.1.2.3") && first.plen == 8, "dump after replace");
  CHECK(has_route(idx, "10.0.0.0", 8), "route 10.0.0.0/8");
  CHECK(!has_route(idx, "172.17.0.0", 24), "route 172.17.0.0/24 gone");
  n = events(ev, e);
  CHECK(saw_addr(e, n, RTM_DELADDR, "172.17.0.2", 24), "RTM_DELADDR old");
  CHECK(saw_addr(e, n, RTM_NEWADDR, "10.1.2.3", 8), "RTM_NEWADDR new");
  CHECK(saw_route(e, n, RTM_DELROUTE, "172.17.0.0", 24), "RTM_DELROUTE old");
  CHECK(saw_route(e, n, RTM_NEWROUTE, "10.0.0.0", 8), "RTM_NEWROUTE new");

  // CAP_NET_ADMIN is checked before the device is looked up.
  pid_t pid = fork();
  if (pid == 0) {
    if (setresgid(65534, 65534, 65534) < 0 || setresuid(65534, 65534, 65534) < 0) _exit(2);
    CHECK_ERRNO(set(s4, SIOCSIFADDR, DEV, "192.168.1.1"), EPERM);
    CHECK_ERRNO(set(s4, SIOCSIFNETMASK, DEV, "255.255.0.0"), EPERM);
    CHECK_ERRNO(set(s4, SIOCSIFADDR, "nosuch0", "192.168.1.1"), EPERM);
    fflush(stdout);
    _exit(parity_failed);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "unprivileged child status %#x", st);
  expect_get(SIOCGIFADDR, "addr after unprivileged attempts", "10.1.2.3");

  // 0.0.0.0 is how netd clears IPv4: the primary address goes (with its route) and nothing is added,
  // so the netmask request that follows finds no address.
  events(ev, e);
  CHECK_OK(set(s4, SIOCSIFADDR, DEV, "0.0.0.0"));
  CHECK(addrs_on(idx, NULL) == 0, "0.0.0.0 left %d addresses", addrs_on(idx, NULL));
  CHECK_ERRNO(get(SIOCGIFADDR, DEV, b), EADDRNOTAVAIL);
  CHECK(!has_route(idx, "10.0.0.0", 8), "route 10.0.0.0/8 gone");
  n = events(ev, e);
  CHECK(saw_addr(e, n, RTM_DELADDR, "10.1.2.3", 8), "RTM_DELADDR on clear");
  CHECK(!saw_addr(e, n, RTM_NEWADDR, "0.0.0.0", 0), "RTM_NEWADDR 0.0.0.0");
  CHECK_ERRNO(set(s4, SIOCSIFNETMASK, DEV, "0.0.0.0"), EADDRNOTAVAIL);
  // Again with no address: still fine, still none.
  CHECK_OK(set(s4, SIOCSIFADDR, DEV, "0.0.0.0"));
  CHECK(addrs_on(idx, NULL) == 0, "second 0.0.0.0 left addresses");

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
