#define _GNU_SOURCE
// nfnetlink_log (NFNL_SUBSYS_ULOG) config messages, as sent by Android netd's NFLOG listener.
// A single message for a subsystem the kernel has not registered gets an NLMSG_ERROR ack with
// the native errno, with and without NLM_F_ACK; sendmsg itself succeeds.
#include <arpa/inet.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <unistd.h>

#include "parity.h"

#define ULOG_SUBSYS 4
#define MSG_CONFIG 1
#define CFG_CMD 1
#define CFG_MODE 2

struct req {
  struct nlmsghdr h;
  struct nfgenmsg g;
  char attr[16];
};

static int send_cfg(int fd, int flags, int group, int attrtype, const void *payload, int plen, int seq) {
  struct req r;
  memset(&r, 0, sizeof(r));
  struct nlattr *a = (struct nlattr *)r.attr;
  a->nla_type = attrtype;
  a->nla_len = sizeof(*a) + plen;
  memcpy(a + 1, payload, plen);
  int alen = (a->nla_len + 3) & ~3;
  r.h.nlmsg_len = sizeof(r.h) + sizeof(r.g) + alen;
  r.h.nlmsg_type = (ULOG_SUBSYS << 8) | MSG_CONFIG;
  r.h.nlmsg_flags = NLM_F_REQUEST | flags;
  r.h.nlmsg_seq = seq;
  r.g.nfgen_family = AF_UNSPEC;
  r.g.res_id = htons(group);
  ssize_t n = send(fd, &r, r.h.nlmsg_len, 0);
  CHECK(n == (ssize_t)r.h.nlmsg_len, "send %zd want %u", n, r.h.nlmsg_len);
  char buf[4096];
  n = recv(fd, buf, sizeof(buf), 0);
  CHECK(n >= (ssize_t)(sizeof(struct nlmsghdr) + sizeof(int)), "recv %zd", n);
  if (n < (ssize_t)(sizeof(struct nlmsghdr) + sizeof(int))) return 1;
  struct nlmsghdr *h = (struct nlmsghdr *)buf;
  CHECK(h->nlmsg_type == NLMSG_ERROR && h->nlmsg_seq == (unsigned)seq, "type %d seq %u", h->nlmsg_type, h->nlmsg_seq);
  int e = ((struct nlmsgerr *)NLMSG_DATA(h))->error;
  printf("seq %d flags %#x: error %d\n", seq, flags, e);
  return e;
}

int main(void) {
  int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_NETFILTER);
  CHECK_OK(fd);
  struct timeval tv = {5, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  char unbind = 4, bind_ = 1;
  struct {
    unsigned be_range;
    char mode, pad;
  } __attribute__((packed)) mode = {0, 0, 0};
  int seq = 1;
  for (int ack = 0; ack <= 1; ack++) {
    int f = ack ? NLM_F_ACK : 0;
    CHECK(send_cfg(fd, f, 0, CFG_CMD, &unbind, 1, seq++) == -EINVAL, "PF_UNBIND");
    CHECK(send_cfg(fd, f, 1, CFG_CMD, &bind_, 1, seq++) == -EINVAL, "BIND");
    CHECK(send_cfg(fd, f, 1, CFG_MODE, &mode, 6, seq++) == -EINVAL, "MODE");
  }
  PARITY_DONE();
}
