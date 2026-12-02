// mount_setattr(2): read-only and nosuid/nodev/noexec on a path and on a detached mount, the
// error cases crun relies on (EINVAL, not ENOSYS), and AT_RECURSIVE. Runs as root; it first
// unshares its mount namespace so the mounts stay private. Raw syscalls: the libc may lack wrappers.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif
#define A_RDONLY 0x1
#define A_NOSUID 0x2
#define A_NODEV 0x4
#define A_NOEXEC 0x8
#define A_IDMAP 0x100000

struct attr { uint64_t set, clr, prop, userns; };

static int bad;
#define CHECK(c, ...) do { if (!(c)) { bad++; printf("MISMATCH line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static long msa(int dfd, const char *p, unsigned flags, uint64_t set, uint64_t clr, unsigned long size) {
  struct attr a = {set, clr, 0, 0};
  return syscall(442, dfd, p, flags, &a, size);
}

// Returns errno of creating a file in dir, 0 if it worked.
static int create(const char *dir, const char *name) {
  char p[256];
  snprintf(p, sizeof p, "%s/%s", dir, name);
  int fd = open(p, O_WRONLY | O_CREAT, 0644);
  if (fd < 0) return errno;
  close(fd);
  return 0;
}

int main(void) {
  if (unshare(CLONE_NEWNS)) { printf("FAIL unshare: %s\n", strerror(errno)); return 1; }
  mkdir("/ma", 0755);
  if (mount("tmpfs", "/ma", "tmpfs", 0, "")) { printf("FAIL mount: %s\n", strerror(errno)); return 1; }
  mkdir("/ma/sub", 0755);

  // Detached mount: attributes set before move_mount.
  int fs = syscall(430, "tmpfs", 0);
  CHECK(fs >= 0, "fsopen: %s", strerror(errno));
  CHECK(syscall(431, fs, 6, NULL, NULL, 0) == 0, "fsconfig create: %s", strerror(errno));
  int mfd = syscall(432, fs, 0, 0);
  CHECK(mfd >= 0, "fsmount: %s", strerror(errno));
  long r = msa(mfd, "", AT_EMPTY_PATH, A_NOSUID | A_NODEV | A_NOEXEC, 0, sizeof(struct attr));
  CHECK(r == 0, "setattr on detached mount: %ld %s", r, strerror(errno));
  r = syscall(429, mfd, "", AT_FDCWD, "/ma/sub", 4 /* F_EMPTY_PATH */);
  CHECK(r == 0, "move_mount: %s", strerror(errno));
  struct statfs sf;
  CHECK(statfs("/ma/sub", &sf) == 0, "statfs");
  CHECK((sf.f_flags & (ST_NOSUID | ST_NODEV | ST_NOEXEC)) == (ST_NOSUID | ST_NODEV | ST_NOEXEC), "f_flags %lx", (long)sf.f_flags);

  // Path: read-only, then writable again.
  r = msa(AT_FDCWD, "/ma", 0, A_RDONLY, 0, sizeof(struct attr));
  CHECK(r == 0, "set rdonly: %ld %s", r, strerror(errno));
  CHECK(create("/ma", "f") == EROFS, "write on rdonly mount");
  r = msa(AT_FDCWD, "/ma", 0, 0, A_RDONLY, sizeof(struct attr));
  CHECK(r == 0, "clear rdonly: %ld %s", r, strerror(errno));
  CHECK(create("/ma", "f") == 0, "write after clearing rdonly");

  // Errors that make crun fall back to mount(2).
  errno = 0;
  r = msa(AT_FDCWD, "/ma", 0, A_IDMAP, 0, sizeof(struct attr));
  CHECK(r == -1 && errno == EINVAL, "idmap: %ld %s", r, strerror(errno));
  errno = 0;
  r = msa(AT_FDCWD, "/ma", 0x1, 0, 0, sizeof(struct attr));
  CHECK(r == -1 && errno == EINVAL, "unknown flag: %ld %s", r, strerror(errno));
  errno = 0;
  r = msa(AT_FDCWD, "/ma", 0, 0, 0, 8);
  CHECK(r == -1 && errno == EINVAL, "size 8: %ld %s", r, strerror(errno));

  // AT_RECURSIVE reaches the submount.
  mkdir("/ma2", 0755);
  CHECK(mount("tmpfs", "/ma2", "tmpfs", 0, "") == 0, "mount /ma2");
  mkdir("/ma2/s", 0755);
  CHECK(mount("tmpfs", "/ma2/s", "tmpfs", 0, "") == 0, "mount /ma2/s");
  r = msa(AT_FDCWD, "/ma2", AT_RECURSIVE, A_RDONLY, 0, sizeof(struct attr));
  CHECK(r == 0, "recursive rdonly: %ld %s", r, strerror(errno));
  CHECK(create("/ma2", "f") == EROFS, "write on /ma2");
  CHECK(create("/ma2/s", "f") == EROFS, "write on /ma2/s");

  if (bad) return 1;
  printf("mntattr ok\n");
  return 0;
}
