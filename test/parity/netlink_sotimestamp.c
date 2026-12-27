#define _GNU_SOURCE
// SO_TIMESTAMP / SO_TIMESTAMPNS are generic SOL_SOCKET options, valid on netlink sockets of
// every protocol (netd's NFLOG listener sets SO_TIMESTAMP on NETLINK_NETFILTER). They share one
// flag: setting either to 0 clears both, getsockopt shows only the one last enabled.
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <unistd.h>

#include "parity.h"

#ifndef SO_TIMESTAMPNS
#define SO_TIMESTAMPNS 35
#endif

static int getint(int fd, int opt) {
  int v = -1;
  socklen_t l = sizeof(v);
  if (getsockopt(fd, SOL_SOCKET, opt, &v, &l) < 0) return -1;
  return v;
}

static int setint(int fd, int opt, int v) { return setsockopt(fd, SOL_SOCKET, opt, &v, sizeof(v)); }

static void options(int proto) {
  int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, proto);
  CHECK_OK(fd);
  CHECK(getint(fd, SO_TIMESTAMP) == 0, "initial SO_TIMESTAMP %d (proto %d)", getint(fd, SO_TIMESTAMP), proto);
  CHECK(getint(fd, SO_TIMESTAMPNS) == 0, "initial SO_TIMESTAMPNS %d", getint(fd, SO_TIMESTAMPNS));
  CHECK_OK(setint(fd, SO_TIMESTAMP, 1));
  CHECK(getint(fd, SO_TIMESTAMP) == 1, "SO_TIMESTAMP after set %d", getint(fd, SO_TIMESTAMP));
  CHECK(getint(fd, SO_TIMESTAMPNS) == 0, "SO_TIMESTAMPNS after SO_TIMESTAMP %d", getint(fd, SO_TIMESTAMPNS));
  CHECK_OK(setint(fd, SO_TIMESTAMPNS, 1));
  CHECK(getint(fd, SO_TIMESTAMP) == 0, "SO_TIMESTAMP after NS set %d", getint(fd, SO_TIMESTAMP));
  CHECK(getint(fd, SO_TIMESTAMPNS) == 1, "SO_TIMESTAMPNS after set %d", getint(fd, SO_TIMESTAMPNS));
  CHECK_OK(setint(fd, SO_TIMESTAMP, 5));  // any nonzero value enables
  CHECK(getint(fd, SO_TIMESTAMP) == 1, "SO_TIMESTAMP after 5 %d", getint(fd, SO_TIMESTAMP));
  CHECK_OK(setint(fd, SO_TIMESTAMP, 0));
  CHECK(getint(fd, SO_TIMESTAMP) == 0 && getint(fd, SO_TIMESTAMPNS) == 0, "after clear %d %d",
        getint(fd, SO_TIMESTAMP), getint(fd, SO_TIMESTAMPNS));
  CHECK_OK(setint(fd, SO_TIMESTAMPNS, 1));
  CHECK_OK(setint(fd, SO_TIMESTAMPNS, 0));
  CHECK(getint(fd, SO_TIMESTAMP) == 0 && getint(fd, SO_TIMESTAMPNS) == 0, "after NS clear %d %d",
        getint(fd, SO_TIMESTAMP), getint(fd, SO_TIMESTAMPNS));
  char b[2] = {1, 0};
  CHECK_ERRNO(setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, b, 2), EINVAL);
  CHECK_ERRNO(setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, b, 2), EINVAL);
  close(fd);
}

// netlink_recvmsg does not call sock_recv_timestamp: no timestamp control message.
static void recv_cmsg(int opt) {
  int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_ROUTE);
  CHECK_OK(fd);
  CHECK_OK(setint(fd, opt, 1));
  struct {
    struct nlmsghdr h;
    struct rtgenmsg g;
  } req = {.h = {.nlmsg_len = sizeof(req), .nlmsg_type = RTM_GETLINK, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
                 .nlmsg_seq = 1},
           .g = {.rtgen_family = AF_UNSPEC}};
  struct sockaddr_nl to = {.nl_family = AF_NETLINK};
  CHECK(sendto(fd, &req, sizeof(req), 0, (struct sockaddr *)&to, sizeof(to)) == sizeof(req), "sendto");
  char buf[8192], ctl[256];
  struct iovec iov = {buf, sizeof(buf)};
  struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctl, .msg_controllen = sizeof(ctl)};
  ssize_t n = recvmsg(fd, &m, 0);
  CHECK(n > 0, "recvmsg %zd", n);
  CHECK(m.msg_controllen == 0, "opt %d: controllen %zu, want no cmsg", opt, (size_t)m.msg_controllen);
  close(fd);
}

int main(void) {
  options(NETLINK_ROUTE);
  options(NETLINK_NETFILTER);
  options(NETLINK_KOBJECT_UEVENT);
  recv_cmsg(SO_TIMESTAMP);
  recv_cmsg(SO_TIMESTAMPNS);
  PARITY_DONE();
}
