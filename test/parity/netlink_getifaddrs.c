#define _GNU_SOURCE
// What userspace sees of the container's own network (docker's default: lo and eth0): getifaddrs()
// (glibc: RTM_GETLINK and RTM_GETADDR dumps), an RTM_GETADDR dump for AF_INET6 and the interface
// ioctls. Values differ between sandboxes, so they are cross-checked: the netmask and broadcast of
// getifaddrs() against the prefix length of the netlink dump and the SIOCGIF* answers, lo is
// 127.0.0.1/8 (not IFF_BROADCAST) and ::1/128. An IPv6 address on eth0 is checked only if
// present. The IPv6 dump message of ::1 (net/ipv6/addrconf.c inet6_fill_ifaddr) has IFA_ADDRESS,
// IFA_CACHEINFO and IFA_FLAGS but no IFA_LOCAL and no IFA_LABEL, prefix 128, RT_SCOPE_HOST; it is
// checked in this netns when ::1 is there, and always in a fresh netns after lo is up. SIOCGIFADDR
// on an interface without an IPv4 address is EADDRNOTAVAIL (lo of a fresh netns, down), on a
// missing one ENODEV.
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

static int prefix_of(const void *mask, int len) {
  const uint8_t *m = mask;
  int n = 0;
  for (int i = 0; i < len; i++)
    for (int b = 7; b >= 0; b--) {
      if (!(m[i] & (1 << b))) return n;
      n++;
    }
  return n;
}

typedef struct {
  int family, plen, ifindex, scope, has_addr, has_local, has_label, has_flags, has_cache;
  unsigned ifa_flags;
  uint8_t addr[16];
} item;

#define MAXI 32

static int dump_addr(int family, item *out) {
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
      if (h->nlmsg_type != RTM_NEWADDR || n >= MAXI) continue;
      item *it = &out[n++];
      memset(it, 0, sizeof *it);
      struct ifaddrmsg *m = NLMSG_DATA(h);
      it->family = m->ifa_family;
      it->plen = m->ifa_prefixlen;
      it->ifindex = m->ifa_index;
      it->scope = m->ifa_scope;
      it->ifa_flags = m->ifa_flags;
      int alen = m->ifa_family == AF_INET ? 4 : 16;
      struct rtattr *ra = IFA_RTA(m);
      int len = IFA_PAYLOAD(h);
      for (; RTA_OK(ra, len); ra = RTA_NEXT(ra, len)) {
        switch (ra->rta_type) {
          case IFA_ADDRESS:
            it->has_addr = 1;
            memcpy(it->addr, RTA_DATA(ra), alen);
            break;
          case IFA_LOCAL: it->has_local = 1; break;
          case IFA_LABEL: it->has_label = 1; break;
          case IFA_FLAGS: it->has_flags = 1; break;
          case IFA_CACHEINFO: it->has_cache = 1; break;
        }
      }
    }
  }
  close(s);
  return n;
}

static item *find6(item *l, int n, int ifindex, const struct in6_addr *a) {
  for (int i = 0; i < n; i++)
    if (l[i].family == AF_INET6 && l[i].ifindex == ifindex && l[i].has_addr && !memcmp(l[i].addr, a, 16)) return &l[i];
  return NULL;
}

static void check_lo6_msg(const char *where, item *it) {
  CHECK(it->plen == 128, "%s: ifa_prefixlen %d", where, it->plen);
  CHECK(it->scope == RT_SCOPE_HOST, "%s: ifa_scope %d", where, it->scope);
  CHECK(it->has_addr, "%s: no IFA_ADDRESS", where);
  CHECK(it->has_cache, "%s: no IFA_CACHEINFO", where);
  CHECK(it->has_flags, "%s: no IFA_FLAGS", where);
  CHECK(!it->has_local, "%s: IFA_LOCAL present", where);
  CHECK(!it->has_label, "%s: IFA_LABEL present", where);
  CHECK(it->ifa_flags & IFA_F_PERMANENT, "%s: ifa_flags %#x lacks IFA_F_PERMANENT", where, it->ifa_flags);
}

static int ioctl_addr(int req, const char *dev, struct in_addr *out) {
  int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  struct ifreq r;
  memset(&r, 0, sizeof r);
  snprintf(r.ifr_name, IFNAMSIZ, "%s", dev);
  int rc = ioctl(s, req, &r);
  int e = errno;
  if (rc == 0 && out) *out = ((struct sockaddr_in *)&r.ifr_addr)->sin_addr;
  close(s);
  errno = e;
  return rc;
}

static void body_fresh(void) {
  CHECK_OK(unshare(CLONE_NEWNET));
  struct in_addr a;
  // lo is down and has no address in a new netns.
  CHECK_ERRNO(ioctl_addr(SIOCGIFADDR, "lo", &a), EADDRNOTAVAIL);
  CHECK_ERRNO(ioctl_addr(SIOCGIFADDR, "nosuch0", &a), ENODEV);
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq r;
  memset(&r, 0, sizeof r);
  snprintf(r.ifr_name, IFNAMSIZ, "lo");
  CHECK_OK(ioctl(s, SIOCGIFFLAGS, &r));
  r.ifr_flags |= IFF_UP;
  CHECK_OK(ioctl(s, SIOCSIFFLAGS, &r));
  close(s);
  CHECK(ioctl_addr(SIOCGIFADDR, "lo", &a) == 0 && a.s_addr == htonl(INADDR_LOOPBACK), "lo up: SIOCGIFADDR %s",
        inet_ntoa(a));
  CHECK(ioctl_addr(SIOCGIFNETMASK, "lo", &a) == 0 && a.s_addr == htonl(0xff000000), "lo up: SIOCGIFNETMASK %s",
        inet_ntoa(a));
  item d[MAXI];
  int n = dump_addr(AF_INET6, d);
  struct in6_addr lo6 = IN6ADDR_LOOPBACK_INIT;
  item *it = find6(d, n, if_nametoindex("lo"), &lo6);
  CHECK(it != NULL, "fresh netns: no ::1 on lo after it came up (%d messages)", n);
  if (it) check_lo6_msg("fresh netns ::1", it);
}

int main(void) {
  // The Windows legs run with network=none (lo only).
  if (!if_nametoindex("eth0")) SKIP("no eth0");
  struct ifaddrs *all = NULL;
  CHECK_OK(getifaddrs(&all));
  item d4[MAXI], d6[MAXI];
  int n4 = dump_addr(AF_INET, d4), n6 = dump_addr(AF_INET6, d6);
  int saw_lo4 = 0, saw_lo6 = 0, saw_eth4 = 0;

  for (struct ifaddrs *a = all; a; a = a->ifa_next) {
    if (!a->ifa_addr) continue;
    int fam = a->ifa_addr->sa_family;
    int lo = !strcmp(a->ifa_name, "lo"), eth = !strcmp(a->ifa_name, "eth0");
    if ((!lo && !eth) || (fam != AF_INET && fam != AF_INET6)) continue;
    int idx = if_nametoindex(a->ifa_name);
    CHECK(a->ifa_netmask != NULL, "%s family %d: no netmask", a->ifa_name, fam);
    if (!a->ifa_netmask) continue;
    if (fam == AF_INET) {
      struct in_addr ad = ((struct sockaddr_in *)a->ifa_addr)->sin_addr;
      struct in_addr mk = ((struct sockaddr_in *)a->ifa_netmask)->sin_addr;
      int pl = prefix_of(&mk, 4);
      // Netlink dump: same address on the same interface with the same prefix length.
      int found = 0;
      for (int i = 0; i < n4; i++)
        if (d4[i].ifindex == idx && d4[i].has_addr && !memcmp(d4[i].addr, &ad, 4)) {
          found = 1;
          CHECK(d4[i].plen == pl, "%s: dump prefix %d, getifaddrs netmask /%d", a->ifa_name, d4[i].plen, pl);
        }
      CHECK(found, "%s: %s not in the RTM_GETADDR dump", a->ifa_name, inet_ntoa(ad));
      // The ioctls say the same.
      struct in_addr x;
      CHECK(ioctl_addr(SIOCGIFADDR, a->ifa_name, &x) == 0 && x.s_addr == ad.s_addr, "%s: SIOCGIFADDR", a->ifa_name);
      CHECK(ioctl_addr(SIOCGIFNETMASK, a->ifa_name, &x) == 0 && x.s_addr == mk.s_addr, "%s: SIOCGIFNETMASK",
            a->ifa_name);
      if (lo) {
        saw_lo4 = 1;
        CHECK(ad.s_addr == htonl(INADDR_LOOPBACK), "lo: address %s", inet_ntoa(ad));
        CHECK(pl == 8 && mk.s_addr == htonl(0xff000000), "lo: netmask /%d", pl);
        CHECK(!(a->ifa_flags & IFF_BROADCAST), "lo has IFF_BROADCAST");
      } else {
        saw_eth4 = 1;
        CHECK(a->ifa_flags & IFF_UP, "eth0 lacks IFF_UP (flags %#x)", a->ifa_flags);
        CHECK(a->ifa_flags & IFF_RUNNING, "eth0 lacks IFF_RUNNING (flags %#x)", a->ifa_flags);
        CHECK(!(a->ifa_flags & IFF_LOOPBACK), "eth0 is IFF_LOOPBACK");
        CHECK(a->ifa_broadaddr != NULL, "eth0: no broadcast address");
        if (a->ifa_broadaddr) {
          struct in_addr b = ((struct sockaddr_in *)a->ifa_broadaddr)->sin_addr;
          CHECK(b.s_addr == (ad.s_addr | ~mk.s_addr), "eth0: broadcast %s", inet_ntoa(b));
          CHECK(ioctl_addr(SIOCGIFBRDADDR, "eth0", &x) == 0 && x.s_addr == b.s_addr, "eth0: SIOCGIFBRDADDR");
        }
      }
    } else {
      struct in6_addr ad = ((struct sockaddr_in6 *)a->ifa_addr)->sin6_addr;
      struct in6_addr mk = ((struct sockaddr_in6 *)a->ifa_netmask)->sin6_addr;
      int pl = prefix_of(&mk, 16);
      item *it = find6(d6, n6, idx, &ad);
      CHECK(it != NULL, "%s: IPv6 address not in the dump", a->ifa_name);
      if (it) CHECK(it->plen == pl, "%s: IPv6 dump prefix %d, netmask /%d", a->ifa_name, it->plen, pl);
      if (lo) {
        saw_lo6 = 1;
        struct in6_addr lo6 = IN6ADDR_LOOPBACK_INIT;
        CHECK(!memcmp(&ad, &lo6, 16), "lo: IPv6 address is not ::1");
        CHECK(pl == 128, "lo: IPv6 netmask /%d", pl);
        if (it) check_lo6_msg("own netns ::1", it);
      }
    }
  }
  CHECK(saw_lo4, "getifaddrs: no AF_INET entry for lo");
  CHECK(saw_eth4, "getifaddrs: no AF_INET entry for eth0");
  (void)saw_lo6;  // docker may disable IPv6 in the container; the fresh netns case covers it
  freeifaddrs(all);

  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    parity_failed = 0;
    body_fresh();
    fflush(stdout);
    _exit(parity_failed);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "fresh-netns child status %#x", st);
  PARITY_DONE();
}
