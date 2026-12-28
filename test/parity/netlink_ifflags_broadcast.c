#define _GNU_SOURCE
// IFF_BROADCAST: Linux's ether_setup (net/ethernet/eth.c) gives every Ethernet device (veth, dummy,
// the container's eth0) IFF_BROADCAST|IFF_MULTICAST; loopback has IFF_LOOPBACK and no IFF_BROADCAST.
// SIOCGIFFLAGS, RTM_GETLINK ifi_flags, /sys/class/net/<if>/flags and getifaddrs (which fills
// ifa_broadaddr only under IFF_BROADCAST) must agree. Userspace cannot clear IFF_BROADCAST
// (not in __dev_change_flags' changeable set).
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "parity.h"

static int link_new(const char *name, const char *kind) {
  int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (s < 0) return -errno;
  struct {
    struct nlmsghdr h;
    struct ifinfomsg i;
    char a[128];
  } m;
  memset(&m, 0, sizeof m);
  m.h.nlmsg_type = RTM_NEWLINK;
  m.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  m.i.ifi_family = AF_UNSPEC;
  char *p = m.a;
  struct rtattr *r = (struct rtattr *)p;
  r->rta_type = IFLA_IFNAME;
  r->rta_len = RTA_LENGTH(strlen(name) + 1);
  strcpy(RTA_DATA(r), name);
  p += RTA_ALIGN(r->rta_len);
  struct rtattr *li = (struct rtattr *)p;
  li->rta_type = IFLA_LINKINFO;
  struct rtattr *k = (struct rtattr *)RTA_DATA(li);
  k->rta_type = IFLA_INFO_KIND;
  k->rta_len = RTA_LENGTH(strlen(kind) + 1);
  strcpy(RTA_DATA(k), kind);
  li->rta_len = RTA_LENGTH(RTA_ALIGN(k->rta_len));
  p += RTA_ALIGN(li->rta_len);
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

// Flags of ifindex idx in an RTM_GETLINK dump, or -1.
static long dump_flags(int idx) {
  int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  struct {
    struct nlmsghdr h;
    struct rtgenmsg g;
  } req;
  memset(&req, 0, sizeof req);
  req.h.nlmsg_len = sizeof req;
  req.h.nlmsg_type = RTM_GETLINK;
  req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  req.g.rtgen_family = AF_UNSPEC;
  CHECK_OK(send(s, &req, sizeof req, 0));
  long found = -1;
  int done = 0;
  while (!done) {
    char buf[16384];
    int r = recv(s, buf, sizeof buf, 0);
    if (r <= 0) break;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, r); h = NLMSG_NEXT(h, r)) {
      if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
        done = 1;
        break;
      }
      struct ifinfomsg *m = NLMSG_DATA(h);
      if (m->ifi_index == idx) found = m->ifi_flags;
    }
  }
  close(s);
  return found;
}

static unsigned ioctl_flags(int s, const char *name) {
  struct ifreq r;
  memset(&r, 0, sizeof r);
  snprintf(r.ifr_name, IFNAMSIZ, "%s", name);
  CHECK_OK(ioctl(s, SIOCGIFFLAGS, &r));
  return (unsigned short)r.ifr_flags;
}

static long sys_flags(const char *name) {
  char path[64], buf[32];
  snprintf(path, sizeof path, "/sys/class/net/%s/flags", name);
  FILE *f = fopen(path, "r");
  if (!f) return -1;
  long v = -1;
  if (fgets(buf, sizeof buf, f)) v = strtol(buf, NULL, 0);
  fclose(f);
  return v;
}

static void check_dev(int s, const char *name, int ether, int sysfs) {
  int idx = if_nametoindex(name);
  CHECK(idx > 0, "%s: if_nametoindex", name);
  unsigned f = ioctl_flags(s, name);
  long nl = dump_flags(idx);
  long sf = sysfs ? sys_flags(name) : 0x2;  // sysfs shows the old netns after unshare
  if (ether) {
    CHECK(f & IFF_BROADCAST, "%s: SIOCGIFFLAGS %#x lacks IFF_BROADCAST", name, f);
    // dummy_setup clears IFF_MULTICAST (and sets IFF_NOARP); the others keep ether_setup's.
    if (strncmp(name, "dum", 3)) CHECK(f & IFF_MULTICAST, "%s: SIOCGIFFLAGS %#x lacks IFF_MULTICAST", name, f);
    CHECK(nl >= 0 && (nl & IFF_BROADCAST), "%s: ifi_flags %#lx lacks IFF_BROADCAST", name, nl);
    CHECK(sf >= 0 && (sf & IFF_BROADCAST), "%s: sysfs flags %#lx lacks IFF_BROADCAST", name, sf);
  } else {
    CHECK(f & IFF_LOOPBACK, "%s: SIOCGIFFLAGS %#x lacks IFF_LOOPBACK", name, f);
    CHECK(!(f & IFF_BROADCAST), "%s: SIOCGIFFLAGS %#x has IFF_BROADCAST", name, f);
    CHECK(nl >= 0 && (nl & IFF_LOOPBACK) && !(nl & IFF_BROADCAST), "%s: ifi_flags %#lx", name, nl);
  }
  // ifreq flags are a short: IFF_LOWER_UP (0x10000) only shows in ifi_flags.
  if (nl >= 0) CHECK(((unsigned)nl & 0xffff) == f, "%s: ifi_flags %#lx vs SIOCGIFFLAGS %#x", name, nl, f);
}

int main(void) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  CHECK_OK(s);
  if (if_nametoindex("eth0") == 0) SKIP("no eth0 in the container");
  check_dev(s, "eth0", 1, 1);
  check_dev(s, "lo", 0, 1);

  // getifaddrs: eth0's AF_INET entry has IFF_BROADCAST and ifa_broadaddr = addr | ~netmask.
  struct ifaddrs *ifa, *p;
  CHECK_OK(getifaddrs(&ifa));
  int seen = 0;
  for (p = ifa; p; p = p->ifa_next) {
    if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET || strcmp(p->ifa_name, "eth0")) continue;
    seen = 1;
    CHECK(p->ifa_flags & IFF_BROADCAST, "getifaddrs eth0: ifa_flags %#x lacks IFF_BROADCAST", p->ifa_flags);
    CHECK(p->ifa_broadaddr != NULL, "getifaddrs eth0: ifa_broadaddr is NULL");
    if (p->ifa_broadaddr && p->ifa_netmask) {
      uint32_t a = ((struct sockaddr_in *)p->ifa_addr)->sin_addr.s_addr;
      uint32_t m = ((struct sockaddr_in *)p->ifa_netmask)->sin_addr.s_addr;
      uint32_t b = ((struct sockaddr_in *)p->ifa_broadaddr)->sin_addr.s_addr;
      CHECK(b == (a | ~m), "getifaddrs eth0: broadaddr %#x want %#x", b, a | ~m);
    }
  }
  CHECK(seen, "getifaddrs: no AF_INET entry for eth0");
  freeifaddrs(ifa);

  // Userspace cannot clear IFF_BROADCAST.
  struct ifreq r;
  memset(&r, 0, sizeof r);
  snprintf(r.ifr_name, IFNAMSIZ, "eth0");
  CHECK_OK(ioctl(s, SIOCGIFFLAGS, &r));
  r.ifr_flags &= ~IFF_BROADCAST;
  CHECK_OK(ioctl(s, SIOCSIFFLAGS, &r));
  CHECK(ioctl_flags(s, "eth0") & IFF_BROADCAST, "SIOCSIFFLAGS cleared IFF_BROADCAST");

  // Other Ethernet-type links in a fresh netns.
  CHECK_OK(unshare(CLONE_NEWNET));
  close(s);
  s = socket(AF_INET, SOCK_DGRAM, 0);
  int rc = link_new("dum0", "dummy");
  if (rc < 0) {
    printf("note: creating a dummy link failed (%s)\n", strerror(-rc));
  } else {
    check_dev(s, "dum0", 1, 0);
  }
  rc = link_new("vethp0", "veth");
  if (rc < 0) {
    printf("note: creating a veth pair failed (%s)\n", strerror(-rc));
  } else {
    check_dev(s, "vethp0", 1, 0);
  }
  PARITY_DONE();
}
