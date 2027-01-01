#define _GNU_SOURCE
// Only Ethernet devices can be bridge ports: enslaving a tun device (ARPHRD_NONE) to a bridge fails with EINVAL
// (net/bridge/br_if.c br_add_if). A packet written to the tun device afterwards must not hurt the host; runsc used
// to take the bridge port and panic the Sentry on the first write, because the frame has no Ethernet header
// (ADR 0087 R6; upstream f7a72b9a8).
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <netinet/ip.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "rtnl.h"

static int nest_start(nlm *m, int type) {
  int off = NLMSG_ALIGN(nlm_h(m)->nlmsg_len);
  nlm_attr(m, type, NULL, 0);
  return off;
}

static void nest_end(nlm *m, int off) {
  struct nlmsghdr *h = nlm_h(m);
  ((struct rtattr *)((char *)h + off))->rta_len = h->nlmsg_len - off;
}

static uint16_t csum(const void *p, int n) {
  const uint16_t *w = p;
  uint32_t s = 0;
  for (; n > 1; n -= 2) s += *w++;
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return ~s;
}

int main(void) {
  int tun = open("/dev/net/tun", O_RDWR);
  if (tun < 0) SKIP("no /dev/net/tun: %s", strerror(errno));
  struct ifreq ifr;
  memset(&ifr, 0, sizeof ifr);
  ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
  snprintf(ifr.ifr_name, IFNAMSIZ, "tun0");
  CHECK_OK(ioctl(tun, TUNSETIFF, &ifr));

  int nl = rt_open();
  struct ifinfomsg ifi;
  memset(&ifi, 0, sizeof ifi);
  nlm m;
  nlm_init(&m, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifi, sizeof ifi);
  nlm_str(&m, IFLA_IFNAME, "br0");
  int li = nest_start(&m, IFLA_LINKINFO);
  nlm_str(&m, IFLA_INFO_KIND, "bridge");
  nest_end(&m, li);
  int rc = rt_talk(nl, &m, NULL, 0, NULL);
  if (rc == -EOPNOTSUPP || rc == -ENOTSUP) SKIP("no bridge support: %s", nl_errname(rc));
  CHECK(rc == 0, "create br0: %s", nl_errname(rc));
  unsigned br = if_nametoindex("br0"), tx = if_nametoindex("tun0");
  CHECK(br != 0 && tx != 0, "br0 %u tun0 %u", br, tx);

  // Enslave the tun device: EINVAL.
  memset(&ifi, 0, sizeof ifi);
  ifi.ifi_index = tx;
  nlm_init(&m, RTM_NEWLINK, 0, &ifi, sizeof ifi);
  nlm_u32(&m, IFLA_MASTER, br);
  rc = rt_talk(nl, &m, NULL, 0, NULL);
  CHECK(rc == -EINVAL, "enslave tun0 to br0: %s, want EINVAL", nl_errname(rc));

  // Bring tun0 up and write an IPv4 packet to it, as a guest can.
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  memset(&ifr, 0, sizeof ifr);
  snprintf(ifr.ifr_name, IFNAMSIZ, "tun0");
  CHECK_OK(ioctl(s, SIOCGIFFLAGS, &ifr));
  ifr.ifr_flags |= IFF_UP;
  CHECK_OK(ioctl(s, SIOCSIFFLAGS, &ifr));
  struct iphdr ip;
  memset(&ip, 0, sizeof ip);
  ip.version = 4;
  ip.ihl = 5;
  ip.ttl = 64;
  ip.protocol = 253;  // experimental, nothing listens
  ip.tot_len = htons(sizeof ip);
  ip.saddr = htonl(0xc0000202);
  ip.daddr = htonl(0xc0000201);
  ip.check = csum(&ip, sizeof ip);
  CHECK(write(tun, &ip, sizeof ip) == (ssize_t)sizeof ip, "write to tun0");

  // The sandbox still answers.
  memset(&ifi, 0, sizeof ifi);
  ifi.ifi_index = tx;
  nlm_init(&m, RTM_GETLINK, 0, &ifi, sizeof ifi);
  char resp[4096];
  int rl = 0;
  rc = rt_talk(nl, &m, resp, sizeof resp, &rl);
  CHECK(rc == 0 && rl > 0, "RTM_GETLINK tun0 after the write: %s", nl_errname(rc));
  PARITY_DONE();
}
