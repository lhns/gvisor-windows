// An overlay with both layers on a host directory (Podman's overlay driver
// over its storage bind mount) whose files carry security.selinux, as every
// file on an SELinux host does: copy-up must work. Natively ovl_copy_xattr
// copies the label (Ubuntu, AppArmor); under runsc the upper is the gofer.
// Upper and work are fresh per run (the native run writes the host first).
// parity-docker-flags: -v /tmp/parity-sx2:/sx2
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "parity.h"

static void show(const char* p) {
  char buf[128];
  ssize_t n = lgetxattr(p, "security.selinux", buf, sizeof buf);
  printf("%s: security.selinux n=%zd errno=%d %.*s\n", p, n, n < 0 ? errno : 0,
         n > 0 ? (int)n : 0, buf);
}

int main(void) {
  // The fixture (a host bind mount) exists only in the Linux harness; the Windows
  // legs have no host side to label.
  if (access("/sx2/lower", F_OK) != 0) SKIP("no /sx2 fixture");
  char tmpl[] = "/sx2/run.XXXXXX", p[256], u[256], w[256], o[512];
  char* r = mkdtemp(tmpl);
  CHECK(r != NULL, "mkdtemp");
  if (!r) PARITY_DONE();
  snprintf(u, sizeof u, "%s/u", r);
  snprintf(w, sizeof w, "%s/w", r);
  snprintf(p, sizeof p, "%s/m", r);
  CHECK_OK(mkdir(u, 0755));
  CHECK_OK(mkdir(w, 0755));
  CHECK_OK(mkdir(p, 0755));
  snprintf(o, sizeof o, "lowerdir=/sx2/lower,upperdir=%s,workdir=%s", u, w);
  CHECK_OK(mount("overlay", p, "overlay", 0, o));
  char f[300];
  snprintf(f, sizeof f, "%s/f", p);
  show(f);
  int fd = open(f, O_WRONLY | O_APPEND);
  CHECK_OK(fd);
  if (fd >= 0) {
    CHECK_OK(write(fd, "+", 1));
    close(fd);
  }
  show(f);
  snprintf(f, sizeof f, "%s/d/x", p);
  CHECK_OK(chmod(f, 0600));
  show(f);
  snprintf(f, sizeof f, "%s/l", p);
  CHECK_OK(fchownat(AT_FDCWD, f, 0, 0, AT_SYMLINK_NOFOLLOW));
  snprintf(f, sizeof f, "%s/d/new", p);
  fd = open(f, O_CREAT | O_WRONLY, 0644);
  CHECK_OK(fd);
  if (fd >= 0) close(fd);
  // containers/storage's overlay probe (podman-portable on Fedora): unlink in
  // a lower directory copies the directory up first.
  snprintf(f, sizeof f, "%s/d/y", p);
  CHECK_OK(unlink(f));
  snprintf(f, sizeof f, "%s/f", u);
  struct stat st;
  CHECK_OK(stat(f, &st));  // copied up
  CHECK_OK(umount(p));
  PARITY_DONE();
}
