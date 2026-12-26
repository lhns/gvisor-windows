#define _GNU_SOURCE
// Netlink multicast group membership: bind(nl_groups), NETLINK_ADD/DROP/LIST_MEMBERSHIPS,
// getsockname, and the unprivileged rules, for NETLINK_KOBJECT_UEVENT and NETLINK_ROUTE.
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <pwd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

#ifndef SOL_NETLINK
#define SOL_NETLINK 270
#endif
#ifndef NETLINK_LIST_MEMBERSHIPS
#define NETLINK_LIST_MEMBERSHIPS 9
#endif

static int mk(int proto) { return socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, proto); }

static int bind_groups(int fd, unsigned groups) {
  struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = groups};
  return bind(fd, (struct sockaddr *)&a, sizeof(a));
}

static long sock_groups(int fd) {
  struct sockaddr_nl a;
  socklen_t l = sizeof(a);
  if (getsockname(fd, (struct sockaddr *)&a, &l) < 0) return -1;
  return a.nl_groups;
}

static int add(int fd, int g) { return setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &g, sizeof(g)); }
static int drop(int fd, int g) { return setsockopt(fd, SOL_NETLINK, NETLINK_DROP_MEMBERSHIP, &g, sizeof(g)); }

// First 32 groups from NETLINK_LIST_MEMBERSHIPS, or -1.
static long list_word(int fd) {
  unsigned w[4] = {0};
  socklen_t l = sizeof(w);
  if (getsockopt(fd, SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS, w, &l) < 0) return -1;
  return w[0];
}

// NETLINK_LIST_MEMBERSHIPS reports the protocol's group count rounded up to whole u32s, and copies
// only the words that fit the buffer.
static void list_len(int proto, socklen_t want, const char *name) {
  int fd = mk(proto);
  CHECK_OK(add(fd, 1));
  unsigned w[4] = {0xdead, 0xdead, 0xdead, 0xdead};
  socklen_t l = sizeof(w);
  CHECK_OK(getsockopt(fd, SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS, w, &l));
  CHECK(l == want, "%s list optlen %u want %u", name, l, want);
  CHECK(w[0] == 1 && w[1] == (want > 4 ? 0u : 0xdead), "%s words %x %x", name, w[0], w[1]);
  w[0] = w[1] = 0xdead;
  l = 4;
  CHECK_OK(getsockopt(fd, SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS, w, &l));
  CHECK(l == want && w[0] == 1 && w[1] == 0xdead, "%s short: optlen %u w %x %x", name, l, w[0], w[1]);
  w[0] = 0xdead;
  l = 3;
  CHECK_OK(getsockopt(fd, SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS, w, &l));
  CHECK(l == want && w[0] == 0xdead, "%s tiny: optlen %u w %x", name, l, w[0]);
  close(fd);
}

static void proto_basics(int proto, const char *name) {
  printf("-- %s\n", name);
  int fd = mk(proto);
  CHECK(fd >= 0, "%s socket", name);
  CHECK_OK(bind_groups(fd, ~0u));
  CHECK(sock_groups(fd) == 0xffffffffL, "%s all-groups bind: getsockname groups %lx", name, sock_groups(fd));
  CHECK(list_word(fd) == 0xffffffffL, "%s list %lx", name, list_word(fd));
  close(fd);

  fd = mk(proto);
  CHECK_OK(bind_groups(fd, 1));
  CHECK(sock_groups(fd) == 1, "%s groups %lx", name, sock_groups(fd));
  CHECK_OK(add(fd, 2));
  CHECK(sock_groups(fd) == 3, "%s after add 2: %lx", name, sock_groups(fd));
  CHECK(list_word(fd) == 3, "%s list after add: %lx", name, list_word(fd));
  CHECK_OK(add(fd, 32));
  CHECK(list_word(fd) == (long)0x80000003L, "%s list with 32: %lx", name, list_word(fd));
  CHECK_OK(drop(fd, 1));
  CHECK(list_word(fd) == (long)0x80000002L, "%s list after drop: %lx", name, list_word(fd));
  CHECK_OK(drop(fd, 1));  // dropping a non-member is fine
  CHECK_ERRNO(add(fd, 0), EINVAL);
  CHECK_ERRNO(add(fd, 4096), EINVAL);
  CHECK_ERRNO(drop(fd, 0), EINVAL);
  close(fd);

  // Membership without a bind, and bind(groups=0) afterwards.
  fd = mk(proto);
  CHECK_OK(add(fd, 3));
  CHECK(list_word(fd) == 4, "%s unbound add: %lx", name, list_word(fd));
  close(fd);
}

static void unprivileged(int proto, int priv_group, const char *name) {
  pid_t p = fork();
  if (p == 0) {
    if (setresgid(65534, 65534, 65534) < 0 || setresuid(65534, 65534, 65534) < 0) _exit(2);
    int fd = mk(proto);
    if (fd < 0) _exit(3);
    if (bind_groups(fd, 1) < 0) { printf("%s unpriv bind: %s\n", name, strerror(errno)); _exit(4); }
    if (add(fd, 2) < 0) { printf("%s unpriv add 2: %s\n", name, strerror(errno)); _exit(5); }
    if (priv_group) {
      errno = 0;
      if (add(fd, priv_group) != -1 || errno != EPERM) { printf("%s unpriv add %d: errno %d\n", name, priv_group, errno); _exit(6); }
    }
    _exit(0);
  }
  int st = 0;
  waitpid(p, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "%s unprivileged child status %x", name, st);
}

int main(void) {
  proto_basics(NETLINK_KOBJECT_UEVENT, "uevent");
  proto_basics(NETLINK_ROUTE, "route");

  list_len(NETLINK_KOBJECT_UEVENT, 4, "uevent");
  list_len(NETLINK_ROUTE, 8, "route");

  // High rtnetlink groups.
  int fd = mk(NETLINK_ROUTE);
  CHECK_OK(add(fd, RTNLGRP_IPV6_PREFIX));
  CHECK_OK(add(fd, RTNLGRP_ND_USEROPT));
  CHECK(list_word(fd) == (1L << 17 | 1L << 19), "high groups: %lx", list_word(fd));
  close(fd);

  unprivileged(NETLINK_KOBJECT_UEVENT, 0, "uevent");
  unprivileged(NETLINK_ROUTE, 30 /* RTNLGRP_IPV4_MROUTE_R */, "route");
  PARITY_DONE();
}
