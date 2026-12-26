// security.* xattrs on tmpfs with no LSM: plain xattrs on every file type;
// writes need CAP_SYS_ADMIN (security.capability keeps CAP_SETFCAP), reads
// need nothing. Bionic's property-area init does fsetxattr(security.selinux).
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/capability.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "parity.h"

static const char kSel[] = "security.selinux";
static const char kFoo[] = "security.foo";

// One name through set/get/list/remove, using the l* calls (path not followed)
// so symlinks work too.
static void cycle(const char* path, const char* name, const char* what) {
  char buf[64], list[512];
  printf("-- %s %s\n", what, name);
  CHECK_OK(lsetxattr(path, name, "u:object_r:x:s0", 15, XATTR_CREATE));
  CHECK_ERRNO(lsetxattr(path, name, "y", 1, XATTR_CREATE), EEXIST);
  ssize_t n = lgetxattr(path, name, buf, sizeof buf);
  CHECK(n == 15 && memcmp(buf, "u:object_r:x:s0", 15) == 0, "get n=%zd", n);
  CHECK(lgetxattr(path, name, NULL, 0) == 15, "size query");
  CHECK_ERRNO(lgetxattr(path, name, buf, 4), ERANGE);
  CHECK_OK(lsetxattr(path, name, "new", 3, XATTR_REPLACE));
  n = lgetxattr(path, name, buf, sizeof buf);
  CHECK(n == 3 && memcmp(buf, "new", 3) == 0, "replaced n=%zd", n);
  n = llistxattr(path, list, sizeof list);
  int found = 0;
  for (ssize_t i = 0; i < n; i += strlen(list + i) + 1)
    if (strcmp(list + i, name) == 0) found = 1;
  CHECK(found, "name listed (n=%zd)", n);
  CHECK_OK(lremovexattr(path, name));
  CHECK_ERRNO(lgetxattr(path, name, buf, sizeof buf), ENODATA);
  CHECK_ERRNO(lremovexattr(path, name), ENODATA);
  CHECK_ERRNO(lsetxattr(path, name, "z", 1, XATTR_REPLACE), ENODATA);
}

static void all_names(const char* path, const char* what) {
  cycle(path, kSel, what);
  cycle(path, kFoo, what);
}

static int drop_sys_admin(void) {
  struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
  struct __user_cap_data_struct d[2];
  if (syscall(SYS_capget, &h, d) < 0) return -1;
  for (int i = 0; i < 2; i++) {
    d[i].effective &= ~(i == 0 ? 1u << CAP_SYS_ADMIN : 0);
    d[i].permitted &= ~(i == 0 ? 1u << CAP_SYS_ADMIN : 0);
    d[i].inheritable &= ~(i == 0 ? 1u << CAP_SYS_ADMIN : 0);
  }
  return syscall(SYS_capset, &h, d);
}

int main(void) {
  CHECK_OK(mkdir("/tmp/x", 0755));
  CHECK_OK(mount("tmpfs", "/tmp/x", "tmpfs", 0, ""));
  CHECK_OK(creat("/tmp/x/f", 0644));
  CHECK_OK(mkdir("/tmp/x/d", 0755));
  CHECK_OK(symlink("f", "/tmp/x/s"));
  CHECK_OK(mkfifo("/tmp/x/p", 0644));
  CHECK_OK(mknod("/tmp/x/c", S_IFCHR | 0666, makedev(1, 3)));
  all_names("/tmp/x/f", "regular");
  all_names("/tmp/x/d", "dir");
  all_names("/tmp/x/s", "symlink");
  all_names("/tmp/x/p", "fifo");
  all_names("/tmp/x/c", "chardev");

  // fsetxattr on an open file, as bionic does.
  int fd = open("/tmp/x/f", O_RDWR);
  CHECK_OK(fd);
  CHECK_OK(fsetxattr(fd, kSel, "u:object_r:y:s0", 15, 0));
  char buf[64];
  CHECK(fgetxattr(fd, kSel, buf, sizeof buf) == 15, "fgetxattr");
  close(fd);

  // Sizes: 64 KiB value, 255-byte name.
  static char big[65537];
  memset(big, 'v', sizeof big);
  CHECK_OK(setxattr("/tmp/x/f", kFoo, big, 65536, 0));
  CHECK(getxattr("/tmp/x/f", kFoo, NULL, 0) == 65536, "64K size");
  CHECK_ERRNO(setxattr("/tmp/x/f", kFoo, big, 65537, 0), E2BIG);
  CHECK_OK(removexattr("/tmp/x/f", kFoo));
  char name[300];
  memset(name, 'n', sizeof name);
  memcpy(name, "security.", 9);
  name[255] = 0;
  CHECK_OK(setxattr("/tmp/x/f", name, "1", 1, 0));
  CHECK(getxattr("/tmp/x/f", name, buf, sizeof buf) == 1, "255-byte name");
  name[256] = 0;
  name[255] = 'n';
  CHECK_ERRNO(setxattr("/tmp/x/f", name, "1", 1, 0), ERANGE);
  name[255] = 0;
  CHECK_OK(removexattr("/tmp/x/f", name));

  // Without CAP_SYS_ADMIN (still uid 0): reads work, writes are EPERM.
  CHECK_OK(setxattr("/tmp/x/f", kSel, "keep", 4, 0));
  CHECK_OK(lsetxattr("/tmp/x/s", kSel, "keep", 4, 0));
  pid_t pid = fork();
  if (pid == 0) {
    if (drop_sys_admin() < 0) {
      printf("capset failed\n");
      _exit(2);
    }
    char b[16];
    CHECK(getxattr("/tmp/x/f", kSel, b, sizeof b) == 4, "child get");
    CHECK(lgetxattr("/tmp/x/s", kSel, b, sizeof b) == 4, "child lget");
    CHECK(listxattr("/tmp/x/f", NULL, 0) > 0, "child list");
    CHECK_ERRNO(setxattr("/tmp/x/f", kSel, "no", 2, 0), EPERM);
    CHECK_ERRNO(setxattr("/tmp/x/f", kFoo, "no", 2, 0), EPERM);
    CHECK_ERRNO(lsetxattr("/tmp/x/s", kSel, "no", 2, 0), EPERM);
    CHECK_ERRNO(removexattr("/tmp/x/f", kSel), EPERM);
    CHECK(getxattr("/tmp/x/f", kSel, b, sizeof b) == 4, "child get after");
    _exit(parity_failed);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child status %#x", st);
  PARITY_DONE();
}
