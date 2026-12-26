// security.* xattrs without privilege, natively decided: writes need
// CAP_SYS_ADMIN in the user namespace that owns the filesystem. Root of a user
// namespace may write on a tmpfs it mounted itself but not on the parent's;
// uid 65534 and uid 0 without CAP_SYS_ADMIN are refused. Reads need nothing.
#define _GNU_SOURCE
#include <sys/mount.h>
#include <sys/xattr.h>

#include "unpriv_util.h"

static const char kFoo[] = "security.foo";
static const char kSel[] = "security.selinux";

// The file belongs to a tmpfs of the initial user namespace: every leg is refused.
static void check_refused(const char *path, const char *what) {
  char b[16];
  printf("-- %s %s\n", leg_name[leg], what);
  OP(EPERM, setxattr(path, kFoo, "no", 2, 0));
  OP(EPERM, setxattr(path, kSel, "no", 2, 0));
  OP(EPERM, lsetxattr(path, kFoo, "no", 2, XATTR_CREATE));
  OP(EPERM, removexattr(path, kFoo));
  CHECK(getxattr(path, kFoo, b, sizeof b) == 4 && memcmp(b, "keep", 4) == 0, "get after refused set");
  CHECK(listxattr(path, NULL, 0) > 0, "list");
}

static void body(void) {
  // The parent's tmpfs, a file owned by the uid this leg runs as (mapped to 0
  // in the user namespace).
  check_refused("/tmp/pt/f", "parent tmpfs, own file");
  if (leg == LEG_USERNS) {
    // Native result: CAP_SYS_ADMIN in the user namespace that owns the
    // superblock is what counts, so root of a tmpfs it mounted itself may write.
    char b[16];
    OP(0, mount("tmpfs", "/tmp/ut", "tmpfs", 0, ""));
    int fd = creat("/tmp/ut/f", 0644);
    OP(0, fd);
    close(fd);
    printf("-- userns own tmpfs\n");
    OP(0, setxattr("/tmp/ut/f", kFoo, "mine", 4, XATTR_CREATE));
    OP(0, setxattr("/tmp/ut/f", kSel, "u:object_r:x:s0", 15, 0));
    OP(EEXIST, lsetxattr("/tmp/ut/f", kFoo, "no", 2, XATTR_CREATE));
    CHECK(getxattr("/tmp/ut/f", kFoo, b, sizeof b) == 4 && memcmp(b, "mine", 4) == 0, "get own");
    OP(0, removexattr("/tmp/ut/f", kFoo));
    OP(ENODATA, removexattr("/tmp/ut/f", kFoo));
    // security.capability keeps its rule.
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
