// proc has one superblock per pid namespace (proc_get_tree keys on it), so
// mounting it on top of /proc is EBUSY like sysfs on /sys.
#define _GNU_SOURCE
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "parity.h"

int main(void) {
  CHECK_ERRNO(mount("proc", "/proc", "proc", 0, NULL), EBUSY);
  CHECK_OK(access("/proc/self/status", R_OK));
  CHECK_OK(mkdir("/tmp/p", 0755));
  CHECK_OK(mount("proc", "/tmp/p", "proc", 0, NULL));
  CHECK_OK(access("/tmp/p/self/status", R_OK));
  CHECK_ERRNO(mount("proc", "/tmp/p", "proc", 0, NULL), EBUSY);
  PARITY_DONE();
}
