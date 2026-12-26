#define _GNU_SOURCE
// SO_RCVBUFFORCE / SO_SNDBUFFORCE on netlink sockets (ueventd uses the former): CAP_NET_ADMIN
// only, and not capped by rmem_max/wmem_max.
#include <linux/netlink.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

static int getint(int fd, int opt) {
  int v = -1;
  socklen_t l = sizeof(v);
  if (getsockopt(fd, SOL_SOCKET, opt, &v, &l) < 0) return -1;
  return v;
}

int main(void) {
  int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
  CHECK_OK(fd);
  int big = 8 << 20;  // above the default rmem_max/wmem_max
  CHECK_OK(setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof(big)));
  CHECK_OK(setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &big, sizeof(big)));
  CHECK(getint(fd, SO_SNDBUF) >= big, "sndbuf %d", getint(fd, SO_SNDBUF));
  CHECK(getint(fd, SO_RCVBUF) >= big, "rcvbuf %d", getint(fd, SO_RCVBUF));
  int small = 1 << 20;
  CHECK_OK(setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &small, sizeof(small)));
  CHECK_OK(setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &small, sizeof(small)));
  CHECK(getint(fd, SO_SNDBUF) >= small && getint(fd, SO_SNDBUF) < big, "sndbuf after shrink %d", getint(fd, SO_SNDBUF));

  pid_t p = fork();
  if (p == 0) {
    if (setresuid(65534, 65534, 65534) < 0) _exit(2);
    int u = socket(AF_NETLINK, SOCK_DGRAM, NETLINK_KOBJECT_UEVENT);
    if (u < 0) _exit(3);
    errno = 0;
    if (setsockopt(u, SOL_SOCKET, SO_RCVBUFFORCE, &small, sizeof(small)) != -1 || errno != EPERM) _exit(4);
    errno = 0;
    if (setsockopt(u, SOL_SOCKET, SO_SNDBUFFORCE, &small, sizeof(small)) != -1 || errno != EPERM) _exit(5);
    _exit(0);
  }
  int st = 0;
  waitpid(p, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "unprivileged status %x", st);
  PARITY_DONE();
}
