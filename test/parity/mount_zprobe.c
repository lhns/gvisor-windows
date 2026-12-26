#define _GNU_SOURCE
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>
#include "parity.h"
static int busy(const char* t, const char* d, const char* o) {
  mkdir(d, 0755);
  errno = 0;
  return mount(t, d, t, 0, o) < 0 && errno == EBUSY;
}
static int stack(const char* t, const char* d, const char* o) {
  mkdir(d, 0755);
  if (mount(t, d, t, 0, o) < 0) return 0;
  return busy(t, d, o);
}
int main(void) {
  int b = 0;
  b |= busy("devpts", "/dev/pts", NULL) << 0;
  b |= busy("devpts", "/dev/pts", "newinstance") << 1;
  b |= busy("proc", "/proc", NULL) << 2;
  b |= busy("cgroup2", "/sys/fs/cgroup", NULL) << 3;
  b |= stack("mqueue", "/tmp/mq", NULL) << 4;
  b |= stack("devtmpfs", "/tmp/dt", NULL) << 5;
  b |= stack("cgroup", "/tmp/cg", "none,name=x") << 6;
  return 1 | (b << 1);
}
