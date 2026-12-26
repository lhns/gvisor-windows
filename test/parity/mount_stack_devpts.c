// devpts: every mount is a new instance (since Linux 4.7), so stacking one on its own mount root works, with or without newinstance.
#define _GNU_SOURCE
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "parity.h"

int main(void) {
  CHECK_OK(mkdir("/tmp/pts", 0755));
  CHECK_OK(mount("devpts", "/tmp/pts", "devpts", 0, NULL));
  CHECK_OK(mount("devpts", "/tmp/pts", "devpts", 0, NULL));
  CHECK_OK(mkdir("/tmp/pts2", 0755));
  CHECK_OK(mount("devpts", "/tmp/pts2", "devpts", 0, "newinstance"));
  CHECK_OK(mount("devpts", "/tmp/pts2", "devpts", 0, "newinstance"));
  CHECK_OK(access("/tmp/pts2/ptmx", F_OK));
  PARITY_DONE();
}
