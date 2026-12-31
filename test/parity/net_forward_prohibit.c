#define _GNU_SOURCE
// A forwarded IPv4 packet whose route lookup hits a prohibit, blackhole or unreachable policy rule (net/ipv4/route.c
// ip_route_input_slow -> ip_error, fib_rules.c fib4_rule_action): EACCES sends ICMP destination unreachable code 13
// (administratively prohibited), EINVAL (blackhole) sends nothing, ENETUNREACH sends code 0 (net unreachable). runsc
// mapped these errors to a panic of the forwarding path (ADR 0087 R2). One tun device is both the input and the
// ICMP return path: the packet comes from its on-link peer 10.98.0.2.
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/udp.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "rtnl.h"

static uint16_t csum(const void *p, int n) {
  const uint16_t *w = p;
  uint32_t s = 0;
  for (; n > 1; n -= 2) s += *w++;
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return ~s;
}

// send_udp writes a UDP packet from 10.98.0.2 to dst into the tun device.
static void send_udp(int tun, const char *dst) {
  char b[32];
  memset(b, 0, sizeof b);
  struct iphdr *ip = (struct iphdr *)b;
  ip->version = 4;
  ip->ihl = 5;
  ip->ttl = 64;
  ip->protocol = IPPROTO_UDP;
  ip->tot_len = htons(sizeof b);
  ip->saddr = inet_addr("10.98.0.2");
  ip->daddr = inet_addr(dst);
  ip->check = csum(ip, sizeof *ip);
  struct udphdr *uh = (struct udphdr *)(b + sizeof *ip);
  uh->source = htons(1234);
  uh->dest = htons(53);
  uh->len = htons(sizeof b - sizeof *ip);
  CHECK(write(tun, b, sizeof b) == (ssize_t)sizeof b, "write UDP to %s", dst);
}

// icmp_code drains the tun device for ms and returns the code of the ICMP destination unreachable that came out of
// the host, or -1 if there was none.
static int icmp_code(int tun, int ms) {
  int code = -1;
  struct pollfd pf = {.fd = tun, .events = POLLIN};
  while (poll(&pf, 1, ms) > 0) {
    unsigned char b[2048];
    ssize_t n = read(tun, b, sizeof b);
    if (n < (ssize_t)(sizeof(struct iphdr) + sizeof(struct icmphdr))) continue;
    struct iphdr *ip = (struct iphdr *)b;
    if (ip->version != 4 || ip->protocol != IPPROTO_ICMP) continue;
    struct icmphdr *ic = (struct icmphdr *)(b + ip->ihl * 4);
    if (ic->type == ICMP_DEST_UNREACH) code = ic->code;
  }
  return code;
}

static void add_rule(int rt, int prio, int action, const char *dst) {
  rrule r = rule_new(AF_INET, action);
  rule_prio(&r, prio);
  r.dst_len = 16;
  inet_pton(AF_INET, dst, r.dst);
  r.seen |= B(FRA_DST);
  int e = RULE_ADD(rt, &r);
  CHECK(e == 0, "NEWRULE prio %d: %s", prio, nl_errname(e));
}

int main(void) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  CHECK(s >= 0, "socket");
  int tun = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
  if (tun < 0) SKIP("no /dev/net/tun: %s", strerror(errno));
  struct ifreq ifr;
  memset(&ifr, 0, sizeof ifr);
  ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
  snprintf(ifr.ifr_name, IFNAMSIZ, "fp0");
  CHECK_OK(ioctl(tun, TUNSETIFF, &ifr));
  struct sockaddr_in *sa = (struct sockaddr_in *)&ifr.ifr_addr;
  sa->sin_family = AF_INET;
  sa->sin_addr.s_addr = inet_addr("10.98.0.1");
  CHECK_OK(ioctl(s, SIOCSIFADDR, &ifr));
  sa->sin_addr.s_addr = inet_addr("255.255.255.0");
  CHECK_OK(ioctl(s, SIOCSIFNETMASK, &ifr));
  CHECK_OK(ioctl(s, SIOCGIFFLAGS, &ifr));
  ifr.ifr_flags |= IFF_UP;
  CHECK_OK(ioctl(s, SIOCSIFFLAGS, &ifr));

  int f = open("/proc/sys/net/ipv4/ip_forward", O_WRONLY);
  CHECK(f >= 0, "open ip_forward");
  CHECK(f >= 0 && write(f, "1", 1) == 1, "enable ip_forward");
  if (f >= 0) close(f);

  int rt = rt_open();
  add_rule(rt, 100, FR_ACT_PROHIBIT, "10.97.0.0");
  add_rule(rt, 101, FR_ACT_BLACKHOLE, "10.96.0.0");
  add_rule(rt, 102, FR_ACT_UNREACHABLE, "10.95.0.0");
  (void)icmp_code(tun, 100);  // whatever the device sent while coming up

  send_udp(tun, "10.97.0.5");
  int code = icmp_code(tun, 500);
  CHECK(code == ICMP_PKT_FILTERED, "prohibit: ICMP code %d, want %d (administratively prohibited)", code, ICMP_PKT_FILTERED);

  send_udp(tun, "10.96.0.5");
  code = icmp_code(tun, 500);
  CHECK(code == -1, "blackhole: ICMP code %d, want no reply", code);

  send_udp(tun, "10.95.0.5");
  code = icmp_code(tun, 500);
  CHECK(code == ICMP_NET_UNREACH, "unreachable: ICMP code %d, want %d (net unreachable)", code, ICMP_NET_UNREACH);

  // The sandbox still answers.
  CHECK_OK(ioctl(s, SIOCGIFFLAGS, &ifr));
  PARITY_DONE();
}
