// Toggling conf/<if>/disable_ipv6 drives the IPv6 link-local address of an interface (net/ipv6/addrconf.c
// addrconf_disable_ipv6 -> dev_disable_change -> addrconf_notify NETDEV_DOWN/UP -> addrconf_ifdown /
// addrconf_dev_config -> addrconf_addr_gen). This is what Android's netd and IpClient do to eth0: disable_ipv6=1,
// stable_secret, disable_ipv6=0. Disabling removes the interface's IPv6 addresses and routes; enabling an up
// interface generates the link-local address per addr_gen_mode: 0 EUI-64, 1 none, 2 stable privacy (RFC 7217:
// SHA-1 over secret, fe80::/64, permanent hardware address, DAD counter; ipv6_generate_stable_address).
#include "rtnl.h"

#include <fcntl.h>

static int fd, ifx;
static unsigned char mac[6];

static void put(const char *name, const char *v) {
  char p[128];
  snprintf(p, sizeof p, "/proc/sys/net/ipv6/conf/eth0/%s", name);
  int f = open(p, O_WRONLY);
  CHECK(f >= 0, "open %s", p);
  if (f < 0) return;
  CHECK(write(f, v, strlen(v)) == (ssize_t)strlen(v), "write %s=%s", name, v);
  close(f);
}

static void get(const char *name, char *out, int cap) {
  char p[128];
  snprintf(p, sizeof p, "/proc/sys/net/ipv6/conf/eth0/%s", name);
  int f = open(p, O_RDONLY);
  out[0] = 0;
  if (f < 0) return;
  int n = read(f, out, cap - 1);
  out[n > 0 ? n : 0] = 0;
  close(f);
}

// ll: the 32-hex-digit fe80:: address of eth0 in /proc/net/if_inet6, or "" (count of them in *n).
static void ll(char *out, int *n) {
  out[0] = 0;
  *n = 0;
  FILE *f = fopen("/proc/net/if_inet6", "r");
  if (!f) return;
  char a[64], dev[32];
  unsigned idx, plen, scope, flags;
  while (fscanf(f, "%63s %x %x %x %x %31s", a, &idx, &plen, &scope, &flags, dev) == 6) {
    if (strcmp(dev, "eth0") || strncmp(a, "fe80", 4)) continue;
    (*n)++;
    strcpy(out, a);
  }
  fclose(f);
}

static int ll_route(void) {
  static rroute v[256];
  int n = route_dump(fd, AF_INET6, v, 256), c = 0;
  for (int i = 0; i < n; i++)
    if (v[i].table == RT_TABLE_MAIN && v[i].oif == (uint32_t)ifx && v[i].dst_len == 64 && v[i].dst[0] == 0xfe && v[i].dst[1] == 0x80) c++;
  return c;
}

static uint32_t rol(uint32_t x, int n) { return x << n | x >> (32 - n); }

// sha1_transform: one SHA-1 compression of a 64-byte block from the standard IV, no padding (lib/sha1.c).
static void sha1_block(const unsigned char *blk, uint32_t h[5]) {
  uint32_t w[80], a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476, e = 0xc3d2e1f0;
  for (int i = 0; i < 16; i++) w[i] = blk[4 * i] << 24 | blk[4 * i + 1] << 16 | blk[4 * i + 2] << 8 | blk[4 * i + 3];
  for (int i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
  for (int i = 0; i < 80; i++) {
    uint32_t f, k;
    if (i < 20) f = (b & c) | (~b & d), k = 0x5a827999;
    else if (i < 40) f = b ^ c ^ d, k = 0x6ed9eba1;
    else if (i < 60) f = (b & c) | (b & d) | (c & d), k = 0x8f1bbcdc;
    else f = b ^ c ^ d, k = 0xca62c1d6;
    uint32_t t = rol(a, 5) + f + e + k + w[i];
    e = d, d = c, c = rol(b, 30), b = a, a = t;
  }
  h[0] = 0x67452301 + a, h[1] = 0xefcdab89 + b, h[2] = 0x98badcfe + c, h[3] = 0x10325476 + d, h[4] = 0xc3d2e1f0 + e;
}

static void hex(const unsigned char *a, char *out) {
  for (int i = 0; i < 16; i++) sprintf(out + 2 * i, "%02x", a[i]);
}

int main(void) {
  fd = rt_open();
  ifx = eth0_index();
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq ifr;
  memset(&ifr, 0, sizeof ifr);
  strcpy(ifr.ifr_name, "eth0");
  CHECK_OK(ioctl(s, SIOCGIFHWADDR, &ifr));
  memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
  close(s);
  if (access("/proc/sys/net/ipv6/conf/eth0/disable_ipv6", W_OK)) SKIP("no writable ipv6 conf for eth0");

  char a[64], v[64];
  int n;

  put("disable_ipv6", "1");
  get("disable_ipv6", v, sizeof v);
  CHECK(!strcmp(v, "1\n"), "disable_ipv6 reads %s", v);
  ll(a, &n);
  CHECK(n == 0, "disabled: no link-local address (%d, %s)", n, a);
  CHECK(ll_route() == 0, "disabled: no fe80::/64 route");

  // addr_gen_mode 1 (none): enabling adds no link-local address.
  put("addr_gen_mode", "1");
  put("disable_ipv6", "0");
  ll(a, &n);
  CHECK(n == 0, "mode none: no link-local address (%d, %s)", n, a);

  // addr_gen_mode 0 (EUI-64).
  put("disable_ipv6", "1");
  put("addr_gen_mode", "0");
  put("disable_ipv6", "0");
  unsigned char eui[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, mac[0] ^ 2, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]};
  char want[40];
  hex(eui, want);
  ll(a, &n);
  printf("eui64: %s (want %s)\n", a, want);
  CHECK(n == 1 && !strcmp(a, want), "EUI-64 link-local address (%d, %s)", n, a);
  CHECK(ll_route() == 1, "fe80::/64 route (%d)", ll_route());
  put("disable_ipv6", "1");
  ll(a, &n);
  CHECK(n == 0, "disabled again: address gone (%d, %s)", n, a);
  CHECK(ll_route() == 0, "disabled again: fe80::/64 route gone");

  // stable_secret switches the interface to addr_gen_mode 2 (stable privacy).
  put("stable_secret", "0123:4567:89ab:cdef:0123:4567:89ab:cdef\n");
  get("addr_gen_mode", v, sizeof v);
  CHECK(!strcmp(v, "2\n"), "stable_secret sets addr_gen_mode 2 (%s)", v);
  put("disable_ipv6", "0");
  unsigned char blk[64] = {0}, sec[16] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef};
  memcpy(blk, sec, 16);
  blk[16] = 0xfe, blk[17] = 0x80;  // prefix[2] = fe80:0000 0000:0000; dad_count 0 at offset 56
  // The hardware address is dev->perm_addr, which a veth with a random MAC (the container's eth0) leaves zero.
  uint32_t h[5];
  sha1_block(blk, h);
  unsigned char st[16] = {0xfe, 0x80};
  memcpy(st + 8, &h[0], 4);  // the kernel stores the host-order digest words as is
  memcpy(st + 12, &h[1], 4);
  hex(st, want);
  char first[64];
  ll(first, &n);
  printf("stable: %s (want %s)\n", first, want);
  CHECK(n == 1 && !strcmp(first, want), "stable-privacy link-local address (%d, %s)", n, first);
  CHECK(ll_route() == 1, "stable: fe80::/64 route");

  // Stable: the same after another down and up.
  put("disable_ipv6", "1");
  put("disable_ipv6", "0");
  ll(a, &n);
  CHECK(n == 1 && !strcmp(a, first), "address is stable (%d, %s)", n, a);

  // Writing the value it already has changes nothing.
  put("disable_ipv6", "0");
  ll(a, &n);
  CHECK(n == 1 && !strcmp(a, first), "0 -> 0 keeps the address (%d, %s)", n, a);
  PARITY_DONE();
}
