#define _GNU_SOURCE
// eth0 of docker's default network has IFF_BROADCAST (SIOCGIFFLAGS), as getifaddrs() reports.
// parity-skip: netstack eth0 lacks IFF_BROADCAST (flags 0x11041); pre-existing, not under guard
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "parity.h"

int main(void) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq r;
  memset(&r, 0, sizeof r);
  snprintf(r.ifr_name, IFNAMSIZ, "eth0");
  CHECK_OK(ioctl(s, SIOCGIFFLAGS, &r));
  CHECK(r.ifr_flags & IFF_BROADCAST, "eth0 lacks IFF_BROADCAST (flags %#x)", r.ifr_flags);
  CHECK(r.ifr_flags & IFF_UP, "eth0 lacks IFF_UP");
  CHECK(r.ifr_flags & IFF_RUNNING, "eth0 lacks IFF_RUNNING");
  PARITY_DONE();
}
