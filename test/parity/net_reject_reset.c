#define _GNU_SOURCE
// REJECT --reject-with tcp-reset (net/ipv4/netfilter/ipt_REJECT.c, nf_reject_ipv4.c nf_send_reset) on a TCP
// packet whose DataOffset is larger than the packet or smaller than a TCP header, written to a tun device (no RX
// checksum offload). Linux sends no reset for these (the checksum is wrong). runsc used to slice the header to
// DataOffset and panic the Sentry, or reply to the malformed header (ADR 0087 R5; upstream 65029521d). The rule
// goes in through the raw IPT_SO_SET_REPLACE API.
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <linux/netfilter_ipv4/ipt_REJECT.h>
#include <linux/tcp.h>
#include <netinet/ip.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "parity.h"

#define ENT sizeof(struct ipt_entry)
#define TGT 40  // xt_standard_target, and REJECT with its info, aligned

// Installs the filter table: INPUT holds "-p tcp -j REJECT --reject-with tcp-reset", every chain ends in ACCEPT.
static int install(int s) {
  struct ipt_getinfo info;
  memset(&info, 0, sizeof info);
  strcpy(info.name, "filter");
  socklen_t il = sizeof info;
  if (getsockopt(s, IPPROTO_IP, IPT_SO_GET_INFO, &info, &il) < 0) return -2;

  const int rule = ENT + TGT, pol = ENT + TGT, err = ENT + 64;
  const int total = rule + 3 * pol + err;
  size_t hdr = sizeof(struct ipt_replace);
  char *buf = calloc(1, hdr + total);
  struct ipt_replace *r = (struct ipt_replace *)buf;
  strcpy(r->name, "filter");
  r->valid_hooks = (1 << NF_INET_LOCAL_IN) | (1 << NF_INET_FORWARD) | (1 << NF_INET_LOCAL_OUT);
  r->num_entries = 5;
  r->size = total;
  r->hook_entry[NF_INET_LOCAL_IN] = 0;
  r->underflow[NF_INET_LOCAL_IN] = rule;
  r->hook_entry[NF_INET_FORWARD] = rule + pol;
  r->underflow[NF_INET_FORWARD] = rule + pol;
  r->hook_entry[NF_INET_LOCAL_OUT] = rule + 2 * pol;
  r->underflow[NF_INET_LOCAL_OUT] = rule + 2 * pol;
  r->num_counters = info.num_entries;
  r->counters = calloc(info.num_entries + 1, sizeof(struct xt_counters));

  char *p = buf + hdr;
  int off = 0;
  struct ipt_entry *e = (struct ipt_entry *)p;
  e->ip.proto = IPPROTO_TCP;
  e->target_offset = ENT;
  e->next_offset = rule;
  struct xt_entry_target *t = (struct xt_entry_target *)(p + ENT);
  t->u.user.target_size = TGT;
  strcpy(t->u.user.name, "REJECT");
  ((struct ipt_reject_info *)t->data)->with = IPT_TCP_RESET;
  off += rule;
  for (int i = 0; i < 3; i++) {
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

// send_syn writes a 40 byte IPv4 TCP SYN from 10.99.0.2 to 10.99.0.1 with the given DataOffset (in 32-bit words)
// and a zero TCP checksum.
static void send_syn(int tun, int doff) {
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
  th->doff = doff;
  th->syn = 1;
  CHECK(write(tun, b, sizeof b) == (ssize_t)sizeof b, "write SYN doff=%d", doff);
}

// saw_reset drains the tun device for ms and reports whether an IPv4 TCP reset came out of the host.
static int saw_reset(int tun, int ms) {
  int seen = 0;
  struct pollfd pf = {.fd = tun, .events = POLLIN};
  while (poll(&pf, 1, ms) > 0) {
    unsigned char b[2048];
    ssize_t n = read(tun, b, sizeof b);
    if (n < (ssize_t)(sizeof(struct iphdr) + sizeof(struct tcphdr))) continue;
    struct iphdr *ip = (struct iphdr *)b;
    if (ip->version == 4 && ip->protocol == IPPROTO_TCP && ((struct tcphdr *)(b + ip->ihl * 4))->rst) seen = 1;
  }
  return seen;
}

int main(void) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  CHECK(s >= 0, "socket");
  if (install(s) < 0) {
    if (errno == ENOENT || errno == ENOPROTOOPT) SKIP("no iptables filter table: %s", strerror(errno));
    CHECK(0, "install the REJECT rule");
    PARITY_DONE();
  }

  int tun = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
  if (tun < 0) SKIP("no /dev/net/tun: %s", strerror(errno));
  struct ifreq ifr;
  memset(&ifr, 0, sizeof ifr);
  ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
  snprintf(ifr.ifr_name, IFNAMSIZ, "rj0");
  CHECK_OK(ioctl(tun, TUNSETIFF, &ifr));
  struct sockaddr_in *sa = (struct sockaddr_in *)&ifr.ifr_addr;
  sa->sin_family = AF_INET;
  sa->sin_addr.s_addr = inet_addr("10.99.0.1");
  CHECK_OK(ioctl(s, SIOCSIFADDR, &ifr));
  sa->sin_addr.s_addr = inet_addr("255.255.255.0");
  CHECK_OK(ioctl(s, SIOCSIFNETMASK, &ifr));
  CHECK_OK(ioctl(s, SIOCGIFFLAGS, &ifr));
  ifr.ifr_flags |= IFF_UP;
  CHECK_OK(ioctl(s, SIOCSIFFLAGS, &ifr));

  // DataOffset 15 (60 bytes) in a 20 byte TCP segment; then 1 (4 bytes), below the minimum header.
  send_syn(tun, 15);
  CHECK(!saw_reset(tun, 300), "reset sent for a DataOffset larger than the packet");
  send_syn(tun, 1);
  CHECK(!saw_reset(tun, 300), "reset sent for a DataOffset below the minimum header");

  // The sandbox still answers.
  struct ipt_getinfo info;
  memset(&info, 0, sizeof info);
  strcpy(info.name, "filter");
  socklen_t il = sizeof info;
  CHECK_OK(getsockopt(s, IPPROTO_IP, IPT_SO_GET_INFO, &info, &il));
  CHECK(info.num_entries == 5, "filter table has %u entries, want 5", info.num_entries);
  PARITY_DONE();
}
