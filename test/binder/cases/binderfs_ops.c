// binderfs operations beyond the kernel selftest: renames, what cannot be
// created or removed, BINDER_CTL_ADD names and limits, mount options, device
// numbers, the ioctls of a device that M1 knows. Each mount is its own
// instance; the case makes its own in a private mount namespace.
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <linux/android/binder.h>
#include <linux/android/binderfs.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include "parity.h"

static char root[64];

static int mount_binderfs(const char *dir, const char *opts) {
  return mount("binder", dir, "binder", 0, opts);
}

static void path(char *buf, const char *dir, const char *name) {
  snprintf(buf, 512, "%s/%s", dir, name);
}

// add_device returns 0 or -errno of BINDER_CTL_ADD.
static int add_device(const char *dir, const char *name, struct binderfs_device *out) {
  char p[512];
  struct binderfs_device d;
  memset(&d, 0, sizeof(d));
  strncpy(d.name, name, sizeof(d.name) - 1);
  path(p, dir, "binder-control");
  int fd = open(p, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -errno;
  int r = ioctl(fd, BINDER_CTL_ADD, &d);
  int e = errno;
  close(fd);
  if (out) *out = d;
  return r < 0 ? -e : 0;
}

static int exists(const char *dir, const char *name) {
  char p[512];
  struct stat st;
  path(p, dir, name);
  return lstat(p, &st) == 0;
}

static int has_entry(const char *dir, const char *name) {
  DIR *d = opendir(dir);
  struct dirent *e;
  int found = 0;
  if (!d) return 0;
  while ((e = readdir(d)))
    if (!strcmp(e->d_name, name)) found = 1;
  closedir(d);
  return found;
}

static int rename_in(const char *dir, const char *from, const char *to) {
  char a[512], b[512];
  path(a, dir, from);
  path(b, dir, to);
  return rename(a, b);
}

static void try_mount(const char *opts, int want_errno) {
  char dir[] = "/tmp/bfsmXXXXXX";
  CHECK(mkdtemp(dir) != NULL, "mkdtemp");
  errno = 0;
  int r = mount_binderfs(dir, opts);
  if (want_errno == 0) {
    CHECK(r == 0, "mount -o %s", opts);
    if (r == 0) umount2(dir, MNT_DETACH);
  } else {
    CHECK(r == -1 && errno == want_errno, "mount -o %s: got %d errno %d, want errno %d", opts, r, errno, want_errno);
    if (r == 0) umount2(dir, MNT_DETACH);
  }
  rmdir(dir);
}

int main(void) {
  CHECK_OK(unshare(CLONE_NEWNS));
  CHECK_OK(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, 0));
  strcpy(root, "/tmp/bfsXXXXXX");
  CHECK(mkdtemp(root) != NULL, "mkdtemp");
  if (mount_binderfs(root, NULL) != 0) {
    if (errno == ENODEV) SKIP("binderfs missing");
    CHECK(0, "mount binderfs");
    PARITY_DONE();
  }
  char p[512], q[512];

  // The root: control, features and the default devices.
  CHECK(has_entry(root, "binder-control"), "binder-control listed");
  CHECK(has_entry(root, "features"), "features listed");
  CHECK(has_entry(root, "binder") && has_entry(root, "hwbinder") && has_entry(root, "vndbinder"), "default devices listed");

  // Device numbers and modes: the ioctl reply, st_rdev and 0600 agree.
  struct binderfs_device d1, d2;
  CHECK(add_device(root, "dev1", &d1) == 0, "add dev1");
  struct stat st;
  path(p, root, "dev1");
  CHECK_OK(stat(p, &st));
  CHECK(S_ISCHR(st.st_mode), "dev1 is a char device");
  CHECK((st.st_mode & 07777) == 0600, "dev1 mode %o", st.st_mode & 07777);
  CHECK(major(st.st_rdev) == d1.major && minor(st.st_rdev) == d1.minor, "st_rdev %u:%u, reply %u:%u", major(st.st_rdev), minor(st.st_rdev), d1.major, d1.minor);
  CHECK(st.st_uid == 0 && st.st_gid == 0, "dev1 owner %u:%u", st.st_uid, st.st_gid);
  path(p, root, "binder-control");
  CHECK_OK(stat(p, &st));
  CHECK(S_ISCHR(st.st_mode) && (st.st_mode & 07777) == 0600, "binder-control mode %o", st.st_mode);
  CHECK(major(st.st_rdev) == d1.major && minor(st.st_rdev) != d1.minor, "binder-control rdev %u:%u", major(st.st_rdev), minor(st.st_rdev));

  // chmod works on devices (setup scripts do it).
  path(p, root, "dev1");
  CHECK_OK(chmod(p, 0666));
  CHECK_OK(stat(p, &st));
  CHECK((st.st_mode & 07777) == 0666, "chmod dev1: %o", st.st_mode & 07777);

  // BINDER_CTL_ADD: duplicates and names.
  CHECK(add_device(root, "dev1", NULL) == -EEXIST, "duplicate name");
  CHECK(add_device(root, "binder", NULL) == -EEXIST, "default device name");
  CHECK(add_device(root, "features", NULL) == -EEXIST, "features name");
  CHECK(add_device(root, "binder-control", NULL) == -EEXIST, "binder-control name");
  CHECK(add_device(root, "", NULL) == -EACCES, "empty name");
  CHECK(add_device(root, ".", NULL) == -EACCES, "dot");
  CHECK(add_device(root, "..", NULL) == -EACCES, "dotdot");
  CHECK(add_device(root, "a/b", NULL) == -EACCES, "slash");
  CHECK(add_device(root, ".hidden", NULL) == 0, "dot-name");
  CHECK(exists(root, ".hidden"), ".hidden exists");

  // A long name is cut at 255 bytes; the reply keeps the cut name.
  {
    struct binderfs_device d;
    char fd_path[512];
    memset(&d, 'n', sizeof(d.name));  // no NUL: the driver terminates it
    path(fd_path, root, "binder-control");
    int cfd = open(fd_path, O_RDONLY);
    CHECK(cfd >= 0, "open binder-control");
    CHECK_OK(ioctl(cfd, BINDER_CTL_ADD, &d));
    CHECK(strlen(d.name) == BINDERFS_MAX_NAME, "cut name length %zu", strlen(d.name));
    close(cfd);
  }

  // Unknown ioctl on binder-control, bad pointer on BINDER_CTL_ADD.
  path(p, root, "binder-control");
  int cfd = open(p, O_RDONLY);
  CHECK(cfd >= 0, "open binder-control");
  CHECK_ERRNO(ioctl(cfd, BINDER_VERSION, &d1), EINVAL);
  CHECK_ERRNO(ioctl(cfd, BINDER_CTL_ADD, (void *)8), EFAULT);
  close(cfd);

  // BINDER_VERSION: the protocol version; a bad pointer.
  path(p, root, "dev1");
  int fd = open(p, O_RDWR | O_CLOEXEC);
  CHECK(fd >= 0, "open dev1");
  struct binder_version v = {0};
  CHECK_OK(ioctl(fd, BINDER_VERSION, &v));
  CHECK(v.protocol_version == BINDER_CURRENT_PROTOCOL_VERSION, "version %d", v.protocol_version);
  // The C driver fails put_user with EINVAL (the Rust one would say EFAULT); the native control rules.
  CHECK_ERRNO(ioctl(fd, BINDER_VERSION, (void *)8), EINVAL);
  CHECK_ERRNO(ioctl(fd, _IO('b', 99), 0), EINVAL);

  // An unlinked device keeps working through the open file; unlink again is ENOENT.
  CHECK_OK(unlink(p));
  CHECK(!exists(root, "dev1"), "dev1 gone");
  CHECK_OK(ioctl(fd, BINDER_VERSION, &v));
  CHECK_ERRNO(open(p, O_RDWR), ENOENT);
  close(fd);

  // Cannot be removed: control (EPERM), features (EISDIR / EPERM).
  path(p, root, "binder-control");
  CHECK_ERRNO(unlink(p), EPERM);
  path(p, root, "features");
  CHECK_ERRNO(unlink(p), EISDIR);
  CHECK_ERRNO(rmdir(p), EPERM);
  path(p, root, "features/extended_error");
  CHECK_ERRNO(unlink(p), EPERM);

  // Cannot be created: files, directories, nodes, links.
  path(p, root, "newfile");
  CHECK_ERRNO(open(p, O_CREAT | O_RDWR, 0600), EACCES);
  CHECK_ERRNO(mkdir(p, 0700), EPERM);
  CHECK_ERRNO(mknod(p, S_IFCHR | 0600, makedev(1, 3)), EPERM);
  CHECK_ERRNO(symlink("binder", p), EPERM);
  path(q, root, "binder");
  CHECK_ERRNO(link(q, p), EPERM);
  path(p, root, "features/newfile");
  CHECK_ERRNO(open(p, O_CREAT | O_RDWR, 0600), EACCES);

  // Features are read-only files with fixed contents.
  {
    static const struct { const char *n, *c; } f[] = {{"oneway_spam_detection", "1\n"}, {"extended_error", "1\n"}};
    for (int i = 0; i < 2; i++) {
      char buf[8] = {0};
      path(p, root, "features");
      strcat(p, "/");
      strcat(p, f[i].n);
      int ffd = open(p, O_RDONLY);
      CHECK(ffd >= 0, "open %s", f[i].n);
      CHECK(read(ffd, buf, sizeof(buf)) == 2 && !strcmp(buf, f[i].c), "feature %s = %s", f[i].n, buf);
      close(ffd);
    }
  }

  // Renames: control stays; features and devices move; a device replaces a device.
  CHECK_ERRNO(rename_in(root, "binder-control", "ctl2"), EPERM);
  CHECK_ERRNO(rename_in(root, ".hidden", "binder-control"), EPERM);
  CHECK_OK(rename_in(root, ".hidden", "moved"));
  CHECK(!exists(root, ".hidden") && exists(root, "moved"), "device renamed");
  CHECK(add_device(root, "dev3", &d2) == 0, "add dev3");
  CHECK_OK(rename_in(root, "dev3", "moved"));
  CHECK(!exists(root, "dev3") && exists(root, "moved"), "device replaced");
  path(p, root, "moved");
  CHECK_OK(stat(p, &st));
  CHECK(minor(st.st_rdev) == d2.minor, "replacement kept its minor %u, want %u", minor(st.st_rdev), d2.minor);
  CHECK_OK(rename_in(root, "features", "features2"));
  CHECK(exists(root, "features2/extended_error") && !exists(root, "features"), "features renamed");
  CHECK_OK(rename_in(root, "features2", "features"));
  CHECK(exists(root, "features/extended_error"), "features renamed back");

  // A second mount is its own instance.
  {
    char dir2[] = "/tmp/bfs2XXXXXX";
    CHECK(mkdtemp(dir2) != NULL, "mkdtemp");
    CHECK_OK(mount_binderfs(dir2, NULL));
    CHECK(!exists(dir2, "moved") && exists(dir2, "binder"), "second mount has its own devices");
    CHECK(add_device(dir2, "moved", NULL) == 0, "same name on the other mount");
    CHECK(add_device(dir2, "binder", NULL) == -EEXIST, "defaults on the other mount");
    umount2(dir2, MNT_DETACH);
    rmdir(dir2);
  }
  umount2(root, MNT_DETACH);
  rmdir(root);

  // Mount options.
  try_mount("max=4", 0);
  try_mount("max=2", ENOSPC);  // three default devices do not fit
  try_mount("max=1048577", EINVAL);
  try_mount("max=abc", EINVAL);
  try_mount("bogus=1", EINVAL);
  try_mount("stats=bogus", EINVAL);
  try_mount("stats=global", 0);
  {
    char dir[] = "/tmp/bfsmXXXXXX";
    CHECK(mkdtemp(dir) != NULL, "mkdtemp");
    CHECK_OK(mount_binderfs(dir, "max=4"));
    CHECK(add_device(dir, "x1", NULL) == 0, "fourth device");
    CHECK(add_device(dir, "x2", NULL) == -ENOSPC, "fifth device");
    path(p, dir, "x1");
    CHECK_OK(unlink(p));
    CHECK(add_device(dir, "x2", NULL) == 0, "room again after unlink");
    umount2(dir, MNT_DETACH);
    rmdir(dir);
  }
  PARITY_DONE();
}
