// open(O_TMPFILE) on an overlay directory (overlayfs ovl_tmpfile, Linux 6.6+):
// redroid's tombstoned does this on the container root. Run on directories
// that exist only in the lower layer and in the upper layer, on the container
// root and on an overlay the case mounts itself.
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

#ifndef O_TMPFILE
#define O_TMPFILE (020000000 | O_DIRECTORY)
#endif

static int has_entry(const char* dir, const char* name) {
  DIR* d = opendir(dir);
  if (!d) return -1;
  int found = 0;
  struct dirent* e;
  while ((e = readdir(d))) {
    if (strcmp(e->d_name, name) == 0) found = 1;
  }
  closedir(d);
  return found;
}

static void check_dir(const char* dir) {
  char path[256], proc[64], buf[16];
  struct stat st, st2;
  snprintf(path, sizeof path, "%s/tf-linked", dir);
  printf("-- %s\n", dir);

  // Plain tmpfile: open, writable, unnamed, mode follows the umask.
  umask(022);
  int fd = open(dir, O_TMPFILE | O_RDWR, 0666);
  CHECK_OK(fd);
  if (fd < 0) return;
  CHECK_OK(fstat(fd, &st));
  CHECK(S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0644, "mode %o",
        st.st_mode);
  CHECK(st.st_nlink == 0, "nlink %lu", (unsigned long)st.st_nlink);
  CHECK(st.st_uid == 0 && st.st_gid == 0, "owner %u:%u", st.st_uid, st.st_gid);
  CHECK(write(fd, "hello", 5) == 5, "write");
  memset(buf, 0, sizeof buf);
  CHECK(pread(fd, buf, 5, 0) == 5 && memcmp(buf, "hello", 5) == 0, "pread");
  CHECK_OK(ftruncate(fd, 3));
  CHECK_OK(fstat(fd, &st));
  CHECK(st.st_size == 3, "size %ld", (long)st.st_size);
  CHECK_OK(fchmod(fd, 0600));

  // Not visible in the directory before linking.
  CHECK(has_entry(dir, "tf-linked") == 0, "visible early");

  // Link via AT_EMPTY_PATH (CAP_DAC_READ_SEARCH).
  CHECK_OK(linkat(fd, "", AT_FDCWD, path, AT_EMPTY_PATH));
  CHECK_OK(fstat(fd, &st));
  CHECK(st.st_nlink == 1, "nlink after link %lu", (unsigned long)st.st_nlink);
  CHECK_OK(stat(path, &st2));
  CHECK(st2.st_ino == st.st_ino && st2.st_size == 3 &&
            (st2.st_mode & 07777) == 0600,
        "linked file differs");
  CHECK(has_entry(dir, "tf-linked") == 1, "not listed after link");
  int rfd = open(path, O_RDONLY);
  CHECK_OK(rfd);
  memset(buf, 0, sizeof buf);
  CHECK(read(rfd, buf, 8) == 3 && memcmp(buf, "hel", 3) == 0, "read back");
  close(rfd);
  // A second name is fine too, then both go away.
  CHECK_ERRNO(linkat(fd, "", AT_FDCWD, path, AT_EMPTY_PATH), EEXIST);
  CHECK_OK(unlink(path));
  CHECK_OK(fstat(fd, &st));
  CHECK(st.st_nlink == 0, "nlink after unlink %lu", (unsigned long)st.st_nlink);
  close(fd);

  // Link via /proc/self/fd/N.
  fd = open(dir, O_TMPFILE | O_WRONLY, 0600);
  CHECK_OK(fd);
  if (fd >= 0) {
    snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
    CHECK_OK(linkat(AT_FDCWD, proc, AT_FDCWD, path, AT_SYMLINK_FOLLOW));
    CHECK_OK(fstat(fd, &st));
    CHECK(st.st_nlink == 1, "proc nlink %lu", (unsigned long)st.st_nlink);
    CHECK_OK(unlink(path));
    close(fd);
  }

  // O_EXCL: the file can never be linked.
  fd = open(dir, O_TMPFILE | O_RDWR | O_EXCL, 0600);
  CHECK_OK(fd);
  if (fd >= 0) {
    snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
    CHECK_ERRNO(linkat(AT_FDCWD, proc, AT_FDCWD, path, AT_SYMLINK_FOLLOW),
                ENOENT);
    CHECK_ERRNO(linkat(fd, "", AT_FDCWD, path, AT_EMPTY_PATH), ENOENT);
    CHECK(has_entry(dir, "tf-linked") == 0, "excl visible");
    close(fd);
  }

  // Argument errors, as natively.
  CHECK_ERRNO(open(dir, O_TMPFILE | O_RDONLY, 0600), EINVAL);
  CHECK_ERRNO(open(dir, O_TMPFILE | O_RDWR | O_CREAT, 0600), EINVAL);
  snprintf(path, sizeof path, "%s/no-such-dir", dir);
  CHECK_ERRNO(open(path, O_TMPFILE | O_RDWR, 0600), ENOENT);
}

// An unprivileged task needs write permission on the directory and owns the
// new file.
static void check_unpriv(const char* dir) {
  CHECK_OK(chmod(dir, 0755));
  pid_t pid = fork();
  CHECK_OK(pid);
  if (pid == 0) {
    if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(10);
    int fd = open(dir, O_TMPFILE | O_RDWR, 0600);
    if (fd >= 0) _exit(11);
    _exit(errno == EACCES ? 0 : 12);
  }
  int status = 0;
  CHECK_OK(waitpid(pid, &status, 0));
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "unpriv denied: %x",
        status);

  CHECK_OK(chmod(dir, 0777));
  pid = fork();
  CHECK_OK(pid);
  if (pid == 0) {
    if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(10);
    umask(077);
    int fd = open(dir, O_TMPFILE | O_RDWR, 0666);
    if (fd < 0) _exit(11);
    struct stat st;
    if (fstat(fd, &st)) _exit(12);
    if (st.st_uid != 1000 || st.st_gid != 1000) _exit(13);
    if ((st.st_mode & 07777) != 0600) _exit(14);
    _exit(0);
  }
  CHECK_OK(waitpid(pid, &status, 0));
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "unpriv create: %x",
        status);
  CHECK_OK(chmod(dir, 0755));
}

int main(void) {
  // The container root: /usr/share comes from the image (lower only under
  // runsc and docker); /ovtf-up is created now (upper).
  check_dir("/usr/share");
  CHECK_OK(mkdir("/ovtf-up", 0755));
  check_dir("/ovtf-up");
  check_unpriv("/ovtf-up");

  // An overlay of our own, tmpfs lower and upper.
  CHECK_OK(mkdir("/tmp/ov", 0755));
  CHECK_OK(mount("tmpfs", "/tmp/ov", "tmpfs", 0, ""));
  CHECK_OK(mkdir("/tmp/ov/l", 0755));
  CHECK_OK(mkdir("/tmp/ov/l/lowdir", 0755));
  CHECK_OK(mkdir("/tmp/ov/l/lowdir2", 0755));
  CHECK_OK(mkdir("/tmp/ov/u", 0755));
  CHECK_OK(mkdir("/tmp/ov/w", 0755));
  CHECK_OK(mkdir("/tmp/ov/m", 0755));
  int f = creat("/tmp/ov/l/file", 0644);
  CHECK_OK(f);
  close(f);
  CHECK_OK(mount("overlay", "/tmp/ov/m", "overlay", 0,
                 "lowerdir=/tmp/ov/l,upperdir=/tmp/ov/u,workdir=/tmp/ov/w"));
  struct stat st;
  CHECK_ERRNO(stat("/tmp/ov/u/lowdir", &st), ENOENT);
  check_dir("/tmp/ov/m/lowdir");
  // The lower-only parent was copied up.
  CHECK_OK(stat("/tmp/ov/u/lowdir", &st));
  CHECK_OK(mkdir("/tmp/ov/m/updir", 0755));
  check_dir("/tmp/ov/m/updir");
  check_unpriv("/tmp/ov/m/lowdir2");
  // The overlay root itself, and a regular file.
  check_dir("/tmp/ov/m");
  CHECK_ERRNO(open("/tmp/ov/m/file", O_TMPFILE | O_RDWR, 0600), ENOTDIR);

  // A read-only overlay refuses.
  CHECK_OK(mount("overlay", "/tmp/ov/m", "overlay", MS_REMOUNT | MS_RDONLY, ""));
  CHECK_ERRNO(open("/tmp/ov/m/lowdir", O_TMPFILE | O_RDWR, 0600), EROFS);
  PARITY_DONE();
}
