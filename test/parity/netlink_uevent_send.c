#define _GNU_SOURCE
// Multicast between uevent sockets: a CAP_NET_ADMIN sender to group 2 (libudev monitor) reaches
// group-2 members, not other groups, not the sender; an unprivileged sender gets EPERM.
#include <linux/netlink.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

static int mk(unsigned groups) {
  int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
  struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = groups};
  if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a)) < 0) return -1;
  return fd;
}

static int send_group(int fd, unsigned groups, const char *msg, size_t n) {
  struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = groups};
  return sendto(fd, msg, n, 0, (struct sockaddr *)&a, sizeof(a));
}

static int readable(int fd, int ms) {
  struct pollfd p = {.fd = fd, .events = POLLIN};
  return poll(&p, 1, ms) > 0;
}

int main(void) {
  static const char msg[] = "libudev\0hello";
  int a = mk(0), b = mk(2), c = mk(4), d = mk(2);
  CHECK(a >= 0 && b >= 0 && c >= 0 && d >= 0, "sockets");
  // The native kernel may also report ECONNREFUSED from the kernel-side unicast; only delivery is checked.
  int r = send_group(a, 2, msg, sizeof(msg));
  printf("sendto group 2: %d errno %d\n", r, r < 0 ? errno : 0);
  CHECK(readable(b, 2000), "member b receives");
  CHECK(readable(d, 100), "member d receives");
  CHECK(!readable(c, 200), "other group c must not receive");
  CHECK(!readable(a, 200), "sender must not receive");

  char buf[64];
  struct sockaddr_nl from;
  socklen_t fl = sizeof(from);
  ssize_t n = recvfrom(b, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
  CHECK(n == (ssize_t)sizeof(msg) && memcmp(buf, msg, sizeof(msg)) == 0, "payload n=%zd", n);
  CHECK(from.nl_groups == 2, "from groups %u", from.nl_groups);
  CHECK(from.nl_pid != 0, "from pid %u", from.nl_pid);

  pid_t p = fork();
  if (p == 0) {
    if (setresuid(65534, 65534, 65534) < 0) _exit(2);
    int u = mk(0);
    if (u < 0) _exit(3);
    errno = 0;
    _exit(send_group(u, 2, msg, sizeof(msg)) == -1 && errno == EPERM ? 0 : 4);
  }
  int st = 0;
  waitpid(p, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "unprivileged sender status %x", st);
  PARITY_DONE();
}
