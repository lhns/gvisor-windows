// proc: stacking on its own mount root works (no EBUSY rule in the control).
#define _GNU_SOURCE
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "parity.h"

int main(void) {
  CHECK_OK(mount("proc", "/proc", "proc", 0, NULL));
  CHECK_OK(access("/proc/self/status", R_OK));
  CHECK_OK(mkdir("/tmp/p", 0755));
  CHECK_OK(mount("proc", "/tmp/p", "proc", 0, NULL));
  CHECK_OK(mount("proc", "/tmp/p", "proc", 0, NULL));
  PARITY_DONE();
}
