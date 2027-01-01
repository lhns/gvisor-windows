#define _GNU_SOURCE
// REDIRECT in nat PREROUTING on an interface without an IPv4 address (net/netfilter/nf_nat_redirect.c
// nf_nat_redirect_ipv4): with no address the packet is dropped (NF_DROP). runsc used the empty main address and
// panicked in the checksum update (ADR 0087 R3). A tun device with no address, up, takes a TCP SYN; nothing may come
// back and the process must keep running. The rule goes in through the raw IPT_SO_SET_REPLACE API.
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <linux/netfilter/nf_nat.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <linux/tcp.h>
#include <netinet/ip.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "parity.h"

#define ENT sizeof(struct ipt_entry)
#define TGT 40  // xt_standard_target, aligned
#define REDIR (sizeof(struct xt_entry_target) + sizeof(struct nf_nat_ipv4_multi_range_compat))
#define RTGT ((REDIR + 7) & ~7u)

// Installs the nat table: PREROUTING holds "-i rd0 -p tcp -j REDIRECT --to-ports 8080", every chain ends in ACCEPT.
static int install(int s) {
  struct ipt_getinfo info;
  memset(&info, 0, sizeof info);
  strcpy(info.name, "nat");
  socklen_t il = sizeof info;
  if (getsockopt(s, IPPROTO_IP, IPT_SO_GET_INFO, &info, &il) < 0) return -2;

  // PREROUTING: the redirect rule and a policy; INPUT, OUTPUT, POSTROUTING: a policy each; then the error entry.
  const int rule = ENT + RTGT, pol = ENT + TGT, err = ENT + 64;
  const int total = rule + 4 * pol + err;
  size_t hdr = sizeof(struct ipt_replace);
  char *buf = calloc(1, hdr + total);
  struct ipt_replace *r = (struct ipt_replace *)buf;
  strcpy(r->name, "nat");
  r->valid_hooks = (1 << NF_INET_PRE_ROUTING) | (1 << NF_INET_LOCAL_IN) | (1 << NF_INET_LOCAL_OUT) | (1 << NF_INET_POST_ROUTING);
  r->num_entries = 6;
  r->size = total;
  r->hook_entry[NF_INET_PRE_ROUTING] = 0;
  r->underflow[NF_INET_PRE_ROUTING] = rule;
  r->hook_entry[NF_INET_LOCAL_IN] = rule + pol;
  r->underflow[NF_INET_LOCAL_IN] = rule + pol;
  r->hook_entry[NF_INET_LOCAL_OUT] = rule + 2 * pol;
  r->underflow[NF_INET_LOCAL_OUT] = rule + 2 * pol;
  r->hook_entry[NF_INET_POST_ROUTING] = rule + 3 * pol;
  r->underflow[NF_INET_POST_ROUTING] = rule + 3 * pol;
  r->num_counters = info.num_entries;
  r->counters = calloc(info.num_entries + 1, sizeof(struct xt_counters));

  char *p = buf + hdr;
  int off = 0;
  struct ipt_entry *e = (struct ipt_entry *)p;
  e->ip.proto = IPPROTO_TCP;
  strcpy(e->ip.iniface, "rd0");
  memset(e->ip.iniface_mask, 0xff, strlen("rd0") + 1);
  e->target_offset = ENT;
  e->next_offset = rule;
  struct xt_entry_target *t = (struct xt_entry_target *)(p + ENT);
  t->u.user.target_size = RTGT;
  strcpy(t->u.user.name, "REDIRECT");
  struct nf_nat_ipv4_multi_range_compat *mr = (struct nf_nat_ipv4_multi_range_compat *)t->data;
  mr->rangesize = 1;
  mr->range[0].flags = NF_NAT_RANGE_PROTO_SPECIFIED;
  mr->range[0].min.tcp.port = mr->range[0].max.tcp.port = htons(8080);
  off += rule;
  for (int i = 0; i < 4; i++) {
    e = (struct ipt_entry *)(p + off);
    e->target_offset = ENT;
    e->next_offset = pol;
    struct xt_standard_target *st = (struct xt_standard_target *)(p + off + ENT);
    st->target.u.target_size = TGT;
    st->verdict = -NF_ACCEPT - 1;
    off += pol;
  }
  e = (struct ipt_entry *)(p + off);
  e->target_offset = ENT;
  e->next_offset = err;
  struct xt_error_target *et = (struct xt_error_target *)(p + off + ENT);
  et->target.u.user.target_size = 64;
  strcpy(et->target.u.user.name, "ERROR");
  strcpy(et->errorname, "ERROR");
  int rc = setsockopt(s, IPPROTO_IP, IPT_SO_SET_REPLACE, buf, hdr + total);
  int saved = errno;
  free(r->counters);
  free(buf);
  errno = saved;
  return rc;
}

static uint16_t csum(const void *p, int n) {
  const uint16_t *w = p;
  uint32_t s = 0;
  for (; n > 1; n -= 2) s += *w++;
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return ~s;
}

// send_syn writes a 40 byte IPv4 TCP SYN from 10.99.0.2 to 10.99.0.1 with a valid checksum.
static void send_syn(int tun) {
  char b[40];
  memset(b, 0, sizeof b);
  struct iphdr *ip = (struct iphdr *)b;
  ip->version = 4;
  ip->ihl = 5;
  ip->ttl = 64;
  ip->protocol = IPPROTO_TCP;
  ip->tot_len = htons(sizeof b);
  ip->saddr = inet_addr("10.99.0.2");
  ip->daddr = inet_addr("10.99.0.1");
  ip->check = csum(ip, sizeof *ip);
  struct tcphdr *th = (struct tcphdr *)(b + sizeof *ip);
  th->source = htons(1234);
  th->dest = htons(80);
  th->seq = htonl(100);
  th->doff = 5;
  th->syn = 1;
  th->window = htons(1000);
  // TCP checksum with the pseudo header.
  struct {
    uint32_t s, d;
    uint8_t z, p;
    uint16_t l;
    struct tcphdr t;
  } ph;
  memset(&ph, 0, sizeof ph);
  ph.s = ip->saddr;
  ph.d = ip->daddr;
  ph.p = IPPROTO_TCP;
  ph.l = htons(sizeof *th);
  ph.t = *th;
  th->check = csum(&ph, sizeof ph);
  CHECK(write(tun, b, sizeof b) == (ssize_t)sizeof b, "write SYN");
}

// saw_packet drains the tun device for ms and reports whether an IPv4 packet came out of the host.
static int saw_packet(int tun, int ms) {
  int seen = 0;
  struct pollfd pf = {.fd = tun, .events = POLLIN};
  while (poll(&pf, 1, ms) > 0) {
    unsigned char b[2048];
    ssize_t n = read(tun, b, sizeof b);
    if (n >= (ssize_t)sizeof(struct iphdr) && ((struct iphdr *)b)->version == 4) seen = 1;
  }
  return seen;
}

int main(void) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  CHECK(s >= 0, "socket");
  if (install(s) < 0) {
    if (errno == ENOENT || errno == ENOPROTOOPT) SKIP("no iptables nat table: %s", strerror(errno));
    CHECK(0, "install the REDIRECT rule");
    PARITY_DONE();
  }

  int tun = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
  if (tun < 0) SKIP("no /dev/net/tun: %s", strerror(errno));
  struct ifreq ifr;
  memset(&ifr, 0, sizeof ifr);
  ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
  snprintf(ifr.ifr_name, IFNAMSIZ, "rd0");
  CHECK_OK(ioctl(tun, TUNSETIFF, &ifr));
  // No address: only bring the device up.
  CHECK_OK(ioctl(s, SIOCGIFFLAGS, &ifr));
  ifr.ifr_flags |= IFF_UP;
  CHECK_OK(ioctl(s, SIOCSIFFLAGS, &ifr));
  (void)saw_packet(tun, 100);  // whatever the device sent while coming up

  send_syn(tun);
  CHECK(!saw_packet(tun, 500), "the host answered a SYN that REDIRECT on an interface without an address drops");

  // The sandbox still answers.
  struct ipt_getinfo info;
  memset(&info, 0, sizeof info);
  strcpy(info.name, "nat");
  socklen_t il = sizeof info;
  CHECK_OK(getsockopt(s, IPPROTO_IP, IPT_SO_GET_INFO, &info, &il));
  CHECK(info.num_entries == 6, "nat table has %u entries, want 6", info.num_entries);
  PARITY_DONE();
}
