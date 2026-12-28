// Overlay copy-up of host files that carry security.selinux, as every file on
// an SELinux host does (podman-portable linux-fedora): writing through an
// overlay must work, and the label stays readable. Natively (Ubuntu, AppArmor)
// ovl_copy_xattr copies it. Under runsc /sx is an overlay with a memory upper
// over the gofer (--overlay2=all:memory, as the engine's root:memory), and the
// case also mounts its own overlay over /t/sx. Files: the fixture.
// parity-runsc-flags: --overlay2=all:memory
// parity-docker-flags: -v /tmp/parity-sx:/sx
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "parity.h"

#define LABEL "system_u:object_r:container_file_t:s0"

static void label(const char* p) {
  char buf[128];
  ssize_t n = lgetxattr(p, "security.selinux", buf, sizeof buf);
  printf("%s: security.selinux n=%zd errno=%d %.*s\n", p, n, n < 0 ? errno : 0,
         n > 0 ? (int)n : 0, buf);
  CHECK(n == (ssize_t)strlen(LABEL) && memcmp(buf, LABEL, n) == 0,
        "%s label n=%zd", p, n);
}

// copyup writes through dir (the overlay's merged view) and reads back.
static void copyup(const char* dir) {
  char p[256];
  snprintf(p, sizeof p, "%s/f", dir);
  label(p);
  int fd = open(p, O_WRONLY);
  CHECK_OK(fd);
  if (fd >= 0) close(fd);
  label(p);
  snprintf(p, sizeof p, "%s/ro", dir);
  CHECK_OK(chmod(p, 0444));
  label(p);
  snprintf(p, sizeof p, "%s/u", dir);
  CHECK_OK(chown(p, 1000, 1000));
  snprintf(p, sizeof p, "%s/d/x", dir);
  CHECK_OK(utimensat(AT_FDCWD, p, NULL, 0));
  label(p);
  snprintf(p, sizeof p, "%s/d", dir);
  label(p);
  snprintf(p, sizeof p, "%s/l", dir);
  CHECK_OK(fchownat(AT_FDCWD, p, 0, 0, AT_SYMLINK_NOFOLLOW));
  label(p);
  snprintf(p, sizeof p, "%s/new", dir);
  fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0644);
  CHECK_OK(fd);
  if (fd >= 0) close(fd);
}

int main(void) {
  // The fixture (a host bind mount) exists only in the Linux harness; the Windows
  // legs have no host side to label.
  if (access("/sx", F_OK) != 0) SKIP("no /sx fixture");
  printf("-- /sx (bind mount; runsc: overlay2 memory upper)\n");
  copyup("/sx");
  printf("-- own overlay over /t/sx, tmpfs upper\n");
  CHECK_OK(mkdir("/tmp/ov", 0755));
  CHECK_OK(mount("tmpfs", "/tmp/ov", "tmpfs", 0, ""));
  CHECK_OK(mkdir("/tmp/ov/u", 0755));
  CHECK_OK(mkdir("/tmp/ov/w", 0755));
  CHECK_OK(mkdir("/tmp/ov/m", 0755));
  CHECK_OK(mount("overlay", "/tmp/ov/m", "overlay", 0,
                 "lowerdir=/t/sx,upperdir=/tmp/ov/u,workdir=/tmp/ov/w"));
  copyup("/tmp/ov/m");
  PARITY_DONE();
}
