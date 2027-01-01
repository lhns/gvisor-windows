// Raw NETLINK_NETFILTER (nf_tables) batch builder for the parity cases: a message and attribute writer and a
// batch sender that returns the first error of the batch. Layout as in libnftnl and
// net/netfilter/nf_tables_api.c; numeric attributes are big endian.
#ifndef NFT_H
#define NFT_H

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "parity.h"

typedef struct {
  char b[16384];
  int len;
} nfb;

static void nfb_init(nfb *m) { memset(m, 0, sizeof *m); }

// nfb_msg starts a message of the given nlmsg type; res_id is the nfgenmsg res_id (host order).
static int nfb_msg(nfb *m, int type, int flags, int family, uint32_t seq, int res_id) {
  int off = m->len;
  struct nlmsghdr *h = (struct nlmsghdr *)(m->b + off);
  struct nfgenmsg *g = NLMSG_DATA(h);
  h->nlmsg_type = type;
  h->nlmsg_flags = NLM_F_REQUEST | flags;
  h->nlmsg_seq = seq;
  g->nfgen_family = family;
  g->version = NFNETLINK_V0;
  g->res_id = htons(res_id);
  m->len += NLMSG_LENGTH(sizeof *g);
  return off;
}

static void nfb_msg_end(nfb *m, int off) { ((struct nlmsghdr *)(m->b + off))->nlmsg_len = m->len - off; }

static void nfb_attr(nfb *m, int type, const void *d, int len) {
  struct nlattr *a = (struct nlattr *)(m->b + m->len);
  a->nla_type = type;
  a->nla_len = NLA_HDRLEN + len;
  if (len) memcpy((char *)a + NLA_HDRLEN, d, len);
  m->len += NLA_ALIGN(a->nla_len);
}
static void nfb_str(nfb *m, int type, const char *s) { nfb_attr(m, type, s, strlen(s) + 1); }
static void nfb_be32(nfb *m, int type, uint32_t v) {
  uint32_t b = htonl(v);
  nfb_attr(m, type, &b, 4);
}
static int nfb_nest(nfb *m, int type) {
  int off = m->len;
  nfb_attr(m, type, NULL, 0);
  return off;
}
static void nfb_nest_end(nfb *m, int off) { ((struct nlattr *)(m->b + off))->nla_len = m->len - off; }

// nft_send sends the batch (begin and end are added around msgs by the caller) and returns the first nonzero
// error of the replies, 0 if none arrives within 1s of silence. -1 if the socket cannot be opened.
static int nft_send(const nfb *m) {
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
  if (fd < 0) return -1;
  struct timeval tv = {1, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  if (send(fd, m->b, m->len, 0) < 0) {
    int e = errno;
    close(fd);
    return -e;
  }
  int first = 0;
  char buf[16384];
  for (;;) {
    int n = recv(fd, buf, sizeof buf, 0);
    if (n < 0) break;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
      if (h->nlmsg_type != NLMSG_ERROR) continue;
      int e = ((struct nlmsgerr *)NLMSG_DATA(h))->error;
      if (e && !first) first = e;
    }
  }
  close(fd);
  return first;
}

#define NFT_BATCH_BEGIN(m, seq) \
  do { int o_ = nfb_msg(m, NFNL_MSG_BATCH_BEGIN, 0, AF_UNSPEC, seq, NFNL_SUBSYS_NFTABLES); nfb_msg_end(m, o_); } while (0)
#define NFT_BATCH_END(m, seq) \
  do { int o_ = nfb_msg(m, NFNL_MSG_BATCH_END, 0, AF_UNSPEC, seq, NFNL_SUBSYS_NFTABLES); nfb_msg_end(m, o_); } while (0)
#define NFT_MSG_TYPE(msg) ((NFNL_SUBSYS_NFTABLES << 8) | (msg))

#endif
