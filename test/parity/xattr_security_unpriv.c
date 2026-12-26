// security.* xattrs without privilege, natively decided: Linux (commoncap.c
// cap_inode_setxattr) asks capable(CAP_SYS_ADMIN) for writes, so root of a user
// namespace is refused too, on a tmpfs it mounted itself as well as on the
// parent's. Reads need nothing.
#define _GNU_SOURCE
#include <sys/mount.h>
#include <sys/xattr.h>

#include "unpriv_util.h"

static const char kFoo[] = "security.foo";
static const char kSel[] = "security.selinux";

static void check_file(const char *path, const char *what, int has_keep) {
  char b[16];
  printf("-- %s %s\n", leg_name[leg], what);
  OP(W(EPERM, EPERM, EPERM), setxattr(path, kFoo, "no", 2, 0));
  OP(W(EPERM, EPERM, EPERM), setxattr(path, kSel, "no", 2, 0));
  OP(W(EPERM, EPERM, EPERM), lsetxattr(path, kFoo, "no", 2, XATTR_CREATE));
  OP(W(EPERM, EPERM, EPERM), removexattr(path, kFoo));
  if (has_keep) {
    CHECK(getxattr(path, kFoo, b, sizeof b) == 4 && memcmp(b, "keep", 4) == 0, "get after refused set");
    CHECK(listxattr(path, NULL, 0) > 0, "list");
  } else {
    CHECK_ERRNO(getxattr(path, kFoo, b, sizeof b), ENODATA);
  }
}

static void body(void) {
  // The parent's tmpfs, a file owned by the uid this leg runs as (mapped to 0
  // in the user namespace).
  check_file("/tmp/pt/f", "parent tmpfs, own file", 1);
  if (leg == LEG_USERNS) {
    OP(0, mount("tmpfs", "/tmp/ut", "tmpfs", 0, ""));
    int fd = creat("/tmp/ut/f", 0644);
    OP(0, fd);
    close(fd);
    check_file("/tmp/ut/f", "own tmpfs", 0);
    // security.capability keeps its rule: no CAP_SYS_ADMIN is asked.
    OP(0, setxattr("/tmp/ut/f", "security.capability", "\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", 20, 0));
  }
}

int main(void) {
  CHECK_OK(mkdir("/tmp/pt", 0755));
  CHECK_OK(mount("tmpfs", "/tmp/pt", "tmpfs", 0, ""));
  CHECK_OK(mkdir("/tmp/ut", 0755));
  CHECK_OK(chmod("/tmp/pt", 0755));
  int fd = creat("/tmp/pt/f", 0644);
  CHECK_OK(fd);
  close(fd);
  CHECK_OK(chown("/tmp/pt/f", 65534, 65534));
  CHECK_OK(setxattr("/tmp/pt/f", kFoo, "keep", 4, 0));
  CHECK_OK(setxattr("/tmp/pt/f", kSel, "keep", 4, 0));
  for (int l = 0; l < NLEGS; l++) run_leg(l, body);
  PARITY_DONE();
}
