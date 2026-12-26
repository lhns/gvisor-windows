// Harness self-check: the case runs as root in a container on both sides.
#include <sys/utsname.h>
#include <unistd.h>

#include "parity.h"

int main(void) {
  struct utsname u;
  CHECK_OK(uname(&u));
  CHECK(geteuid() == 0, "euid %d", geteuid());
  CHECK_OK(access("/proc/self/status", R_OK));
  CHECK_ERRNO(access("/no/such/file", F_OK), ENOENT);
  PARITY_DONE();
}
