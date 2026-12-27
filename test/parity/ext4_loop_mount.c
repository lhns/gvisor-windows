// Mounts ext4 images read-only through loop devices and compares a full tree
// walk with the listing the fixture script made from the source tree
// (ADR 0078). Images and listing: ext4_loop_mount.fixture.sh, in /t.
#include <dirent.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/statfs.h>
#include <sys/xattr.h>
#include <time.h>

#include "loop_util.h"

#define MNT "/mnt/ext"
#define IMG_SIZE (40u * 1024 * 1024)

static char **lines;
static size_t nlines, caplines;

static uint32_t crc32_update(uint32_t crc, const unsigned char *p, size_t n) {
  static uint32_t tab[256];
  static int init;
  if (!init) {
    for (uint32_t i = 0; i < 256; i++) {
      uint32_t c = i;
      for (int k = 0; k < 8; k++) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
      tab[i] = c;
    }
    init = 1;
  }
  crc = ~crc;
  while (n--) crc = tab[(crc ^ *p++) & 0xff] ^ (crc >> 8);
  return ~crc;
}

static void add_line(const char *rel, struct stat *st, const char *abs) {
  char type, size[32] = "-", extra[4200] = "-";
  switch (st->st_mode & S_IFMT) {
    case S_IFDIR: type = 'd'; break;
    case S_IFREG: {
      type = 'f';
      snprintf(size, sizeof(size), "%lld", (long long)st->st_size);
      int fd = open(abs, O_RDONLY);
      CHECK(fd >= 0, "open %s", abs);
      uint32_t c = 0, c2 = 0;
      unsigned char buf[65536];
      ssize_t n;
      while (fd >= 0 && (n = read(fd, buf, sizeof(buf))) > 0) c = crc32_update(c, buf, n);
      if (fd >= 0 && st->st_size > 0) {
        // The same content through a private executable mapping (page cache).
        unsigned char *m = mmap(NULL, st->st_size, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
        CHECK(m != MAP_FAILED, "mmap %s", abs);
        if (m != MAP_FAILED) {
          for (off_t o = 0; o < st->st_size; o += sizeof(buf)) {
            size_t len = st->st_size - o < (off_t)sizeof(buf) ? st->st_size - o : sizeof(buf);
            c2 = crc32_update(c2, m + o, len);
          }
          munmap(m, st->st_size);
          CHECK(c == c2, "mmap content of %s differs from read: %08x %08x", abs, c, c2);
        }
      } else {
        c2 = c;
      }
      if (fd >= 0) close(fd);
      snprintf(extra, sizeof(extra), "%08x", c);
      break;
    }
    case S_IFLNK: {
      type = 'l';
      snprintf(size, sizeof(size), "%lld", (long long)st->st_size);
      char t[4100];
      ssize_t n = readlink(abs, t, sizeof(t) - 1);
      CHECK(n >= 0 && n == st->st_size, "readlink %s", abs);
      if (n < 0) n = 0;
      t[n] = 0;
      snprintf(extra, sizeof(extra), "%s", t);
      break;
    }
    case S_IFCHR: case S_IFBLK:
      type = S_ISCHR(st->st_mode) ? 'c' : 'b';
      snprintf(size, sizeof(size), "%lld", (long long)st->st_size);
      snprintf(extra, sizeof(extra), "%u:%u", major(st->st_rdev), minor(st->st_rdev));
      break;
    case S_IFIFO:
      type = 'p';
      snprintf(size, sizeof(size), "%lld", (long long)st->st_size);
      break;
    default: type = '?'; break;
  }
  char *l = malloc(strlen(rel) + 4300);
  sprintf(l, "%s\t%c\t%04o\t%s\t%u\t%u:%u\t%s", rel, type, st->st_mode & 07777, size,
          (unsigned)st->st_nlink, st->st_uid, st->st_gid, extra);
  if (nlines == caplines) lines = realloc(lines, (caplines = caplines ? caplines * 2 : 256) * sizeof(*lines));
  lines[nlines++] = l;
}

static void walk(const char *rel, const char *abs) {
  DIR *d = opendir(abs);
  CHECK(d != NULL, "opendir %s", abs);
  if (!d) return;
  struct dirent *e;
  while ((e = readdir(d))) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    if (!strcmp(rel, "") && !strcmp(e->d_name, "lost+found")) continue;
    char r[4200], a[4400];
    snprintf(r, sizeof(r), "%s/%s", rel, e->d_name);
    snprintf(a, sizeof(a), "%s%s", MNT, r);
    struct stat st;
    if (lstat(a, &st) < 0) { CHECK(0, "lstat %s", a); continue; }
    add_line(r, &st, a);
    if (S_ISDIR(st.st_mode)) walk(r, a);
  }
  closedir(d);
}

static int cmpline(const void *a, const void *b) {
  return strcmp(*(char *const *)a, *(char *const *)b);
}

static void compare_tree(void) {
  nlines = 0;
  char *root = strdup("/\td\t-\t-\t-\t-\t-");
  lines = realloc(lines, 256 * sizeof(*lines));
  caplines = 256;
  lines[nlines++] = root;
  walk("", MNT);
  qsort(lines, nlines, sizeof(*lines), cmpline);

  FILE *f = fopen("/t/ext4.expected", "r");
  CHECK(f != NULL, "open expected listing");
  if (!f) return;
  char buf[9000];
  size_t i = 0, bad = 0;
  while (fgets(buf, sizeof(buf), f)) {
    buf[strcspn(buf, "\n")] = 0;
    if (i >= nlines || strcmp(buf, lines[i]) != 0) {
      if (bad++ < 5) printf("MISMATCH line %zu\n  want %s\n  got  %s\n", i, buf, i < nlines ? lines[i] : "(none)");
    }
    i++;
  }
  fclose(f);
  CHECK(i == nlines, "listing has %zu lines, want %zu", nlines, i);
  CHECK(bad == 0, "%zu mismatching lines", bad);
  for (size_t k = 0; k < nlines; k++) free(lines[k]);
  nlines = 0;
}

static int bind_image(const char *img, uint64_t off, uint64_t lim, char *dev, size_t n, int *devfd) {
  int idx = lu_get_free(dev, n);
  CHECK_OK(idx);
  if (idx < 0) return -1;
  *devfd = open(dev, O_RDWR | O_CLOEXEC);
  CHECK_OK(*devfd);
  int back = open(img, O_RDONLY | O_CLOEXEC);
  CHECK_OK(back);
  CHECK_OK(lu_configure(*devfd, back, off, lim, LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR, 0, img));
  close(back);
  return idx;
}

static void check_image(const char *img, uint64_t off, uint64_t lim) {
  char dev[64];
  int devfd = -1;
  int idx = bind_image(img, off, lim, dev, sizeof(dev), &devfd);
  if (idx < 0) return;
  CHECK(lu_size(devfd) == (lim ? lim : IMG_SIZE), "device size %llu", (unsigned long long)lu_size(devfd));

  // A writable mount of a read-only device is refused.
  errno = 0;
  int r = mount(dev, MNT, "ext4", 0, NULL);
  printf("OBSERVE rw mount of a read-only loop device: %d errno %d\n", r, r < 0 ? errno : 0);
  CHECK_ERRNO(mount(dev, MNT, "ext4", 0, NULL), EACCES);

  CHECK_OK(mount(dev, MNT, "ext4", MS_RDONLY, NULL));
  struct statfs sfs;
  CHECK_OK(statfs(MNT, &sfs));
  CHECK(sfs.f_type == 0xEF53, "f_type %lx", (long)sfs.f_type);
  CHECK(sfs.f_bsize == 4096, "f_bsize %ld", (long)sfs.f_bsize);
  CHECK(sfs.f_blocks > 0 && sfs.f_blocks <= IMG_SIZE / 4096, "f_blocks %llu", (unsigned long long)sfs.f_blocks);
  compare_tree();

  // Read-only: no writes.
  CHECK_ERRNO(open(MNT "/file.txt", O_WRONLY), EROFS);
  CHECK_ERRNO(open(MNT "/new", O_CREAT | O_WRONLY, 0644), EROFS);
  CHECK_ERRNO(unlink(MNT "/file.txt"), EROFS);
  CHECK_ERRNO(mkdir(MNT "/newdir", 0755), EROFS);
  CHECK_ERRNO(chmod(MNT "/file.txt", 0600), EROFS);
  // No security labels while SELinux is off.
  char v[16];
  CHECK_ERRNO(getxattr(MNT "/file.txt", "security.selinux", v, sizeof(v)), ENODATA);
  CHECK(listxattr(MNT "/file.txt", v, sizeof(v)) == 0, "listxattr");
  // Reads past the end and at odd offsets.
  int fd = open(MNT "/file.txt", O_RDONLY);
  CHECK_OK(fd);
  char b[16];
  CHECK(pread(fd, b, 16, 0) == 6 && memcmp(b, "hello\n", 6) == 0, "read file.txt");
  CHECK(pread(fd, b, 16, 6) == 0, "read at EOF");
  close(fd);
  // A hole reads as zeros.
  fd = open(MNT "/hole", O_RDONLY);
  CHECK_OK(fd);
  unsigned char z[4096];
  CHECK(pread(fd, z, sizeof(z), 4096) == (ssize_t)sizeof(z), "read hole");
  int allzero = 1;
  for (size_t i = 0; i < sizeof(z); i++) allzero &= z[i] == 0;
  CHECK(allzero, "hole is not zero");
  close(fd);

  CHECK_OK(umount(MNT));
  close(devfd);  // last close: autoclear
  usleep(200000);
}

int main(void) {
  mkdir("/mnt", 0755);
  mkdir(MNT, 0755);

  check_image("/t/ext4.img", 0, 0);
  check_image("/t/ext4_off.img", 1 << 20, IMG_SIZE);

  // Not a block device.
  CHECK_ERRNO(mount("/t/ext4.img", MNT, "ext4", MS_RDONLY, NULL), ENOTBLK);
  CHECK_ERRNO(mount("/dev/null", MNT, "ext4", MS_RDONLY, NULL), ENOTBLK);
  CHECK_ERRNO(mount("/no/such/dev", MNT, "ext4", MS_RDONLY, NULL), ENOENT);

  // An unbound loop device, and a device that holds no ext4 filesystem.
  char dev[64];
  int idx = lu_get_free(dev, sizeof(dev));
  CHECK_OK(idx);
  errno = 0;
  int r = mount(dev, MNT, "ext4", MS_RDONLY, NULL);
  printf("OBSERVE mount of an unbound loop device: %d errno %d\n", r, r < 0 ? errno : 0);
  CHECK_ERRNO(mount(dev, MNT, "ext4", MS_RDONLY, NULL), EIO);  // reading the superblock fails
  int devfd = open(dev, O_RDWR | O_CLOEXEC);
  int back = open("/t/ext4_loop_mount", O_RDONLY | O_CLOEXEC);  // the test binary itself
  CHECK_OK(lu_configure(devfd, back, 0, 0, LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR, 0, NULL));
  close(back);
  errno = 0;
  r = mount(dev, MNT, "ext4", MS_RDONLY, NULL);
  printf("OBSERVE mount of a loop device without ext4: %d errno %d\n", r, r < 0 ? errno : 0);
  CHECK_ERRNO(mount(dev, MNT, "ext4", MS_RDONLY, NULL), EINVAL);
  close(devfd);
  usleep(200000);
  PARITY_DONE();
}
