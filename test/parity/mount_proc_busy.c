#define _GNU_SOURCE
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>
#include "parity.h"
int main(void) {
  int bits = 0;
  errno = 0;
  if (mount("proc", "/proc", "proc", 0, NULL) < 0 && errno == EBUSY) bits |= 1;
  mkdir("/tmp/p", 0755);
  errno = 0;
  if (mount("proc", "/tmp/p", "proc", 0, NULL) == 0) bits |= 2;
  errno = 0;
  if (mount("proc", "/tmp/p", "proc", 0, NULL) < 0 && errno == EBUSY) bits |= 4;
  return 100 + bits;
}
