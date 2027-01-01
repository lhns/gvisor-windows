#define _GNU_SOURCE
// TUNSETIFF on an existing tun/tap device in the other mode fails with EINVAL (drivers/net/tun.c
// tun_set_iff: the device's netdev_ops must match IFF_TUN or IFF_TAP), for a device still held open and for a
// persistent one. Before, runsc let a TAP device be re-attached as TUN, which delivers frames without an
// Ethernet header to whatever the TAP device is a port of (ADR 0087 R6; upstream f7a72b9a8).
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "parity.h"

// attach opens /dev/net/tun and attaches it to name in the given mode; returns the fd or -1 (errno set).
static int attach(const char *name, short mode) {
  int fd = open("/dev/net/tun", O_RDWR);
  if (fd < 0) return -1;
  struct ifreq ifr;
  memset(&ifr, 0, sizeof ifr);
  ifr.ifr_flags = mode | IFF_NO_PI;
  snprintf(ifr.ifr_name, IFNAMSIZ, "%s", name);
  if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
    int e = errno;
    close(fd);
    errno = e;
    return -1;
  }
  return fd;
}

int main(void) {
  int probe = open("/dev/net/tun", O_RDWR);
  if (probe < 0) SKIP("no /dev/net/tun: %s", strerror(errno));
  close(probe);

  static const struct {
    const char *name;
    short create, other;
    int persistent;
  } cases[] = {
      {"tm0", IFF_TAP, IFF_TUN, 0},
      {"tm1", IFF_TUN, IFF_TAP, 0},
      {"tm2", IFF_TAP, IFF_TUN, 1},
      {"tm3", IFF_TUN, IFF_TAP, 1},
  };
  for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
    const char *n = cases[i].name;
    int fd = attach(n, cases[i].create);
    CHECK(fd >= 0, "%s: create", n);
    if (fd < 0) continue;
    if (cases[i].persistent) {
      CHECK_OK(ioctl(fd, TUNSETPERSIST, 1));
      close(fd);
      fd = -1;
    }

    // The mode check comes before the busy check, so the open first fd does not change the errno.
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    ifr.ifr_flags = cases[i].other | IFF_NO_PI;
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", n);
    int fd2 = open("/dev/net/tun", O_RDWR);
    CHECK(fd2 >= 0, "%s: open", n);
    if (fd2 >= 0) {
      CHECK_ERRNO(ioctl(fd2, TUNSETIFF, &ifr), EINVAL);
      close(fd2);
    }

    if (cases[i].persistent) {
      // Remove the persistent device.
      int c = attach(n, cases[i].create);
      CHECK(c >= 0, "%s: re-attach in the creating mode", n);
      if (c >= 0) {
        CHECK_OK(ioctl(c, TUNSETPERSIST, 0));
        close(c);
      }
    } else {
      close(fd);
    }
  }
  PARITY_DONE();
}
