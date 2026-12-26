// cgroup2 has a shared superblock: mounting it on its own mount root is EBUSY, on a fresh directory it works.
// parity-runsc-flags: --in-sandbox-cgroup=v2
#define _GNU_SOURCE
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "parity.h"

static void stack(const char* d) {
  CHECK_OK(mkdir(d, 0755));
  CHECK_OK(mount("cgroup2", d, "cgroup2", 0, NULL));
  CHECK_ERRNO(mount("cgroup2", d, "cgroup2", 0, NULL), EBUSY);
}

int main(void) {
  stack("/tmp/m1");
  PARITY_DONE();
}
