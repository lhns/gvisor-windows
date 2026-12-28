// The mount source in /proc/self/mounts (field 1) and /proc/self/mountinfo
// (field 10) is the string given to mount(2) (struct mount's mnt_devname),
// mangled like a path; "none" without one. Bind mounts and moved mounts keep
// the source of the mount they came from. apexd relies on it: a lazily
// restarted apexd rebuilds its package list from /proc/mounts, resolving
// /dev/block/loopN to /sys/block/loopN/loop/backing_file. Image: /t/ext4.img
// (mount_source.fixture.sh).
#include <sys/mount.h>

#include "loop_util.h"

// src_of copies the source of the mount at mnt as FILE lists it: field 1 of
// /proc/self/mounts, or the field after the fstype in /proc/self/mountinfo.
// The last match wins (the topmost mount). Returns 0 if not found.
static int src_of(const char *file, const char *mnt, char *out, size_t n) {
  FILE *f = fopen(file, "r");
  CHECK(f != NULL, "fopen %s", file);
  if (!f) return 0;
  char line[4096];
  int found = 0;
  int info = strstr(file, "mountinfo") != NULL;
  while (fgets(line, sizeof(line), f)) {
    char *tok[64];
    int nt = 0;
    for (char *s = strtok(line, " \n"); s && nt < 64; s = strtok(NULL, " \n")) tok[nt++] = s;
    if (!info) {
      if (nt >= 2 && !strcmp(tok[1], mnt)) { snprintf(out, n, "%s", tok[0]); found = 1; }
      continue;
    }
    if (nt < 5 || strcmp(tok[4], mnt)) continue;
    for (int i = 5; i + 2 < nt; i++)
      if (!strcmp(tok[i], "-")) { snprintf(out, n, "%s", tok[i + 2]); found = 1; break; }
  }
  fclose(f);
  return found;
}

static void expect_src(const char *mnt, const char *want) {
  const char *files[] = {"/proc/self/mounts", "/proc/self/mountinfo"};
  for (int i = 0; i < 2; i++) {
    char got[512] = "";
    int ok = src_of(files[i], mnt, got, sizeof(got));
    CHECK(ok, "%s: no line for %s", files[i], mnt);
    CHECK(!ok || !strcmp(got, want), "%s: source of %s is \"%s\", want \"%s\"", files[i], mnt, got, want);
  }
}

int main(void) {
  const char *a = "/mnt/msrc_a", *b = "/mnt/msrc_b", *c = "/mnt/msrc_c", *e = "/mnt/msrc_e";
  mkdir("/mnt", 0755);
  mkdir(a, 0755); mkdir(b, 0755); mkdir(c, 0755); mkdir(e, 0755);

  // A source string with no meaning to tmpfs is still what the files show.
  CHECK_OK(mount("parity-src", a, "tmpfs", 0, NULL));
  expect_src(a, "parity-src");
  // A bind mount shows the source of the mount it binds, not its own argument.
  CHECK_OK(mount(a, b, NULL, MS_BIND, NULL));
  expect_src(b, "parity-src");
  CHECK_OK(umount(b));
  // Remounting keeps it.
  CHECK_OK(mount(NULL, a, NULL, MS_REMOUNT | MS_RDONLY, NULL));
  expect_src(a, "parity-src");
  // So does moving the mount.
  CHECK_OK(mount(a, c, NULL, MS_MOVE, NULL));
  expect_src(c, "parity-src");
  CHECK_OK(umount(c));
  // Space, tab, newline and backslash are escaped as octal.
  CHECK_OK(mount("a b\\c\td", a, "tmpfs", 0, NULL));
  expect_src(a, "a\\040b\\134c\\011d");
  CHECK_OK(umount(a));
  // No source: "none".
  CHECK_OK(mount(NULL, a, "tmpfs", 0, NULL));
  expect_src(a, "none");
  CHECK_OK(umount(a));

  // apexd's case: ext4 on /dev/block/loopN, and the loop device's backing file.
  char dev[64];
  int idx = lu_get_free(dev, sizeof(dev));
  CHECK(idx >= 0, "loop device: %s", strerror(errno));
  if (idx >= 0) {
    int devfd = open(dev, O_RDWR | O_CLOEXEC), back = open("/t/ext4.img", O_RDONLY | O_CLOEXEC);
    CHECK_OK(devfd);
    CHECK_OK(back);
    CHECK_OK(lu_configure(devfd, back, 0, 0, LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR, 0, "/t/ext4.img"));
    close(back);
    CHECK_OK(mount(dev, e, "ext4", MS_RDONLY, NULL));
    expect_src(e, dev);
    CHECK_OK(mount(e, b, NULL, MS_BIND, NULL));
    expect_src(b, dev);
    CHECK_OK(umount(b));
    char p[128], bf[512] = "";
    snprintf(p, sizeof(p), "/sys/block/loop%d/loop/backing_file", idx);
    int fd = open(p, O_RDONLY);
    CHECK_OK(fd);
    if (fd >= 0) {
      ssize_t n = read(fd, bf, sizeof(bf) - 1);
      CHECK(n > 0, "read %s", p);
      bf[n > 0 ? n : 0] = 0;
      close(fd);
    }
    CHECK(!strcmp(bf, "/t/ext4.img\n"), "%s: \"%s\"", p, bf);
    CHECK_OK(umount(e));
    close(devfd);
  }
  PARITY_DONE();
}
