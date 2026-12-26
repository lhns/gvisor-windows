#define _GNU_SOURCE
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>
#include "parity.h"
int main(void) {
  int b = 0;
  struct statfs s;
  if (statfs("/sys/fs/cgroup", &s) == 0 && s.f_type == 0x63677270) b |= 1;
  errno = 0;
  if (mount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, NULL) < 0) b |= (errno == EBUSY ? 2 : 4);
  mkdir("/tmp/cg", 0755);
  if (mount("cgroup", "/tmp/cg", "cgroup", 0, "none,name=x") == 0) {
    b |= 8;
    errno = 0;
    if (mount("cgroup", "/tmp/cg", "cgroup", 0, "none,name=x") < 0) b |= (errno == EBUSY ? 16 : 32);
  }
  mkdir("/tmp/cg2", 0755);
  if (mount("cgroup2", "/tmp/cg2", "cgroup2", 0, NULL) == 0) {
    b |= 64;
    errno = 0;
    if (mount("cgroup2", "/tmp/cg2", "cgroup2", 0, NULL) < 0 && errno == EBUSY) b |= 128;
  }
  return b ? b : 255;
}
