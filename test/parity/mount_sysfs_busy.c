// Mounting a filesystem with a shared superblock on top of its own mount root
// is EBUSY (fs/namespace.c:do_add_mount). sysfs has one superblock per netns;
// Android's init mounts sysfs on /sys and must not hide /sys/fs/cgroup.
#define _GNU_SOURCE
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

static long ftype(const char* p) {
  struct statfs s;
  return statfs(p, &s) < 0 ? -1 : (long)s.f_type;
}

int main(void) {
  long before = ftype("/sys/fs/cgroup");
  CHECK(before != -1, "/sys/fs/cgroup exists");
  CHECK_ERRNO(mount("sysfs", "/sys", "sysfs", 0, NULL), EBUSY);
  CHECK(ftype("/sys/fs/cgroup") == before, "cgroup mount still visible");

  // A fresh directory is fine: same superblock, new mount.
  CHECK_OK(mkdir("/tmp/s", 0755));
  CHECK_OK(mount("sysfs", "/tmp/s", "sysfs", 0, NULL));
  CHECK_OK(access("/tmp/s/kernel", F_OK));
  // ...but not twice on the same mount root.
  CHECK_ERRNO(mount("sysfs", "/tmp/s", "sysfs", 0, NULL), EBUSY);
  CHECK_OK(umount("/tmp/s"));

  // A new network namespace has its own sysfs superblock.
  pid_t pid = fork();
  if (pid == 0) {
    if (unshare(CLONE_NEWNET | CLONE_NEWNS) < 0) {
      printf("unshare: %m\n");
      _exit(2);
    }
    CHECK_OK(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));
    CHECK_OK(mount("sysfs", "/sys", "sysfs", 0, NULL));
    CHECK_OK(access("/sys/kernel", F_OK));
    CHECK_ERRNO(mount("sysfs", "/sys", "sysfs", 0, NULL), EBUSY);
    _exit(parity_failed);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child status %#x", st);
  PARITY_DONE();
}
