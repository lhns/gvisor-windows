#define _GNU_SOURCE
// SO_ATTACH_BPF on a NETLINK_KOBJECT_UEVENT socket (af_netlink.c calls
// sk_filter on each delivered message, with the message from its first byte):
// healthd's uevent filter. A program that keeps messages by content, a result
// that trims, and SO_DETACH_BPF.
// parity-runsc-flags: --ebpf
#include <linux/netlink.h>
#include <poll.h>
#include <sys/socket.h>

#include "ebpf.h"

#ifndef SO_ATTACH_BPF
#define SO_ATTACH_BPF 50
#endif
#ifndef SO_DETACH_BPF
#define SO_DETACH_BPF SO_DETACH_FILTER
#endif

static int mk(unsigned groups) {
  int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
  struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = groups};
  if (fd < 0 || bind(fd, (struct sockaddr*)&a, sizeof(a)) < 0) return -1;
  return fd;
}

static void send_group(int fd, unsigned groups, const char* msg, size_t n) {
  struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = groups};
  sendto(fd, msg, n, 0, (struct sockaddr*)&a, sizeof(a));
}

static int readable(int fd, int ms) {
  struct pollfd p = {.fd = fd, .events = POLLIN};
  return poll(&p, 1, ms) > 0;
}

static int load_byte_filter(int off, int c, int ret) {
  struct insn p[] = {
      INSN(I_MOV_REG, 6, 1, 0, 0),
      INSN(0x30, 0, 0, 0, off),
      INSN(0x55, 0, 0, 2, c),
      INSN(I_MOV_IMM, 0, 0, 0, ret),
      INSN(I_EXIT, 0, 0, 0, 0),
      INSN(I_MOV_IMM, 0, 0, 0, 0),
      INSN(I_EXIT, 0, 0, 0, 0),
  };
  return load_t(PT_SOCKET_FILTER, 0, p, NINSN(p));
}

int main(void) {
  int tx = mk(0), rx = mk(2), other = mk(2);
  CHECK(tx >= 0 && rx >= 0 && other >= 0, "sockets");
  char buf[64];

  // Keep messages whose first byte is 'K' (as healthd's filter inspects the
  // start of the uevent).
  int keep = load_byte_filter(0, 'K', 0xffff);
  CHECK(keep >= 0, "load filter");
  CHECK_OK(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &keep, sizeof(keep)));
  send_group(tx, 2, "Dropped\0a", 9);
  send_group(tx, 2, "Kept\0b", 6);
  send_group(tx, 2, "Dropped2\0c", 10);
  send_group(tx, 2, "Kend\0d", 6);
  CHECK(readable(rx, 2000), "kept message arrives");
  ssize_t n = recv(rx, buf, sizeof(buf), 0);
  CHECK(n == 6 && !memcmp(buf, "Kept\0b", 6), "first delivered is Kept, n=%zd", n);
  CHECK(readable(rx, 2000), "second kept message arrives");
  n = recv(rx, buf, sizeof(buf), 0);
  CHECK(n == 6 && !memcmp(buf, "Kend\0d", 6), "second delivered is Kend, n=%zd", n);
  CHECK(!readable(rx, 200), "dropped messages never arrive");
  // The other member has no filter and saw all four.
  int cnt = 0;
  while (readable(other, 300)) {
    recv(other, buf, sizeof(buf), 0);
    cnt++;
  }
  CHECK(cnt == 4, "unfiltered member received %d", cnt);

  // A result below the length trims (cap is 1 for netlink: sk_filter).
  int trim = load_byte_filter(0, 'T', 3);
  CHECK(trim >= 0, "load trim filter");
  CHECK_OK(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &trim, sizeof(trim)));
  send_group(tx, 2, "Trimmed\0x", 9);
  CHECK(readable(rx, 2000), "trimmed message arrives");
  n = recv(rx, buf, sizeof(buf), 0);
  CHECK(n == 3 && !memcmp(buf, "Tri", 3), "trimmed to 3 bytes, n=%zd", n);

  // Detach restores delivery.
  CHECK_OK(setsockopt(rx, SOL_SOCKET, SO_DETACH_BPF, &trim, sizeof(trim)));
  send_group(tx, 2, "Anything\0", 9);
  CHECK(readable(rx, 2000), "message after detach");
  n = recv(rx, buf, sizeof(buf), 0);
  CHECK(n == 9, "whole message after detach, n=%zd", n);
  CHECK_ERRNO(setsockopt(rx, SOL_SOCKET, SO_DETACH_BPF, &trim, sizeof(trim)), ENOENT);

  // Wrong type.
  int dev = prog_load_dev("dev");
  CHECK_ERRNO(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &dev, sizeof(dev)), EINVAL);
  PARITY_DONE();
}
