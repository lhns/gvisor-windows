// overlayfs copy-up keeps security.* xattrs (no LSM): ovl_copy_xattr copies
// every name except overlay's private ones.
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "parity.h"

static void expect(const char* path, const char* name, const char* want) {
  char buf[64];
  ssize_t n = lgetxattr(path, name, buf, sizeof buf);
  CHECK(n == (ssize_t)strlen(want) && memcmp(buf, want, n) == 0,
        "%s %s: n=%zd", path, name, n);
}

int main(void) {
  CHECK_OK(mkdir("/tmp/ov", 0755));
  CHECK_OK(mount("tmpfs", "/tmp/ov", "tmpfs", 0, ""));
  CHECK_OK(mkdir("/tmp/ov/l", 0755));
  CHECK_OK(mkdir("/tmp/ov/u", 0755));
  CHECK_OK(mkdir("/tmp/ov/w", 0755));
  CHECK_OK(mkdir("/tmp/ov/m", 0755));
  int fd = creat("/tmp/ov/l/f", 0644);
  CHECK_OK(fd);
  CHECK_OK(write(fd, "data", 4));
  close(fd);
  CHECK_OK(mkdir("/tmp/ov/l/d", 0755));
  CHECK_OK(lsetxattr("/tmp/ov/l/f", "security.foo", "ff", 2, 0));
  CHECK_OK(lsetxattr("/tmp/ov/l/f", "security.selinux", "sf", 2, 0));
  CHECK_OK(lsetxattr("/tmp/ov/l/d", "security.foo", "dd", 2, 0));
  CHECK_OK(mount("overlay", "/tmp/ov/m", "overlay", 0,
                 "lowerdir=/tmp/ov/l,upperdir=/tmp/ov/u,workdir=/tmp/ov/w"));
  expect("/tmp/ov/m/f", "security.foo", "ff");
  CHECK_OK(chmod("/tmp/ov/m/f", 0600));  // copy-up
  CHECK_OK(chmod("/tmp/ov/m/d", 0700));
  expect("/tmp/ov/m/f", "security.foo", "ff");
  expect("/tmp/ov/m/f", "security.selinux", "sf");
  expect("/tmp/ov/m/d", "security.foo", "dd");
  // The upper layer has its own copy.
  expect("/tmp/ov/u/f", "security.foo", "ff");
  expect("/tmp/ov/u/f", "security.selinux", "sf");
  expect("/tmp/ov/u/d", "security.foo", "dd");
  // And it is writable through the overlay afterwards.
  CHECK_OK(setxattr("/tmp/ov/m/f", "security.foo", "gg", 2, 0));
  expect("/tmp/ov/m/f", "security.foo", "gg");
  expect("/tmp/ov/l/f", "security.foo", "ff");
  PARITY_DONE();
}
