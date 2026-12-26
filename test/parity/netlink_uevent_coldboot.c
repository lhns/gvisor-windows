#define _GNU_SOURCE
// Android coldboot: writing "add" to a sysfs uevent file emits a kernel uevent to group 1 of the
// netns' uevent sockets, and the file reads back as an environment.
#include <fcntl.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <unistd.h>

#include "parity.h"

#define UEV "/sys/devices/system/cpu/cpu0/uevent"

int main(void) {
  int s = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
  struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = ~0u};
  CHECK_OK(s);
  CHECK_OK(bind(s, (struct sockaddr *)&a, sizeof(a)));
  struct timeval tv = {.tv_sec = 5};
  CHECK_OK(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)));
  int one = 1;
  CHECK_OK(setsockopt(s, SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)));

  int fd = open(UEV, O_RDWR);
  CHECK_OK(fd);
  if (fd < 0) PARITY_DONE();
  char env[1024];
  ssize_t n = pread(fd, env, sizeof(env) - 1, 0);
  CHECK(n >= 0, "read uevent");
  CHECK_ERRNO(write(fd, "bogus\n", 6), EINVAL);
  CHECK(write(fd, "add", 3) == 3, "write add");

  char buf[2048];
  struct sockaddr_nl from;
  struct iovec iov = {buf, sizeof(buf) - 1};
  char cbuf[256];
  struct msghdr m = {.msg_name = &from, .msg_namelen = sizeof(from), .msg_iov = &iov, .msg_iovlen = 1,
                     .msg_control = cbuf, .msg_controllen = sizeof(cbuf)};
  n = recvmsg(s, &m, 0);
  CHECK(n > 0, "receive uevent");
  if (n > 0) {
    buf[n] = 0;
    CHECK(strncmp(buf, "add@/devices/system/cpu/cpu0", 28) == 0, "header %s", buf);
    int act = 0, dev = 0, sub = 0, seq = 0;
    for (char *p = buf; p < buf + n; p += strlen(p) + 1) {
      if (!strcmp(p, "ACTION=add")) act = 1;
      if (!strcmp(p, "DEVPATH=/devices/system/cpu/cpu0")) dev = 1;
      if (!strcmp(p, "SUBSYSTEM=cpu")) sub = 1;
      if (!strncmp(p, "SEQNUM=", 7)) seq = 1;
    }
    CHECK(act && dev && sub && seq, "env act=%d dev=%d sub=%d seq=%d", act, dev, sub, seq);
    CHECK(from.nl_pid == 0 && from.nl_groups == 1, "from pid %u groups %u", from.nl_pid, from.nl_groups);
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    CHECK(c && c->cmsg_type == SCM_CREDENTIALS, "credentials");
    if (c && c->cmsg_type == SCM_CREDENTIALS) {
      struct ucred *u = (struct ucred *)CMSG_DATA(c);
      CHECK(u->uid == 0 && u->pid == 0, "cred uid %d pid %d", u->uid, u->pid);
    }
  }
  PARITY_DONE();
}
