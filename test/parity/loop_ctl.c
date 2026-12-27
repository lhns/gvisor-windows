// /dev/loop-control and the loop ioctls on read-only backings (ADR 0078).
#include <sys/mman.h>
#include <time.h>

#include "loop_util.h"

#define IMG "/tmp/loop_ctl.img"
#define IMGSZ (256 * 1024)

static unsigned char pat(size_t i) { return (unsigned char)(i * 7 + 3); }

static int readfile(const char *p, char *buf, size_t n) {
  int fd = open(p, O_RDONLY);
  if (fd < 0) return -1;
  ssize_t r = read(fd, buf, n - 1);
  close(fd);
  if (r < 0) return -1;
  buf[r] = 0;
  return (int)r;
}

static int getstatus(int fd, struct loop_info64 *li) {
  memset(li, 0, sizeof(*li));
  return ioctl(fd, LOOP_GET_STATUS64, li);
}

// LOOP_CLR_FD on a device that is open elsewhere (udev probes a new loop device
// for a moment on a real host) is deferred to the last close: close fd, wait
// for the device to be unbound and open it again.
static int reopen_after_clear(int fd, const char *dev);

static void wait_unbound(const char *dev) {
  for (int i = 0; i < 100; i++) {
    int fd = open(dev, O_RDONLY);
    if (fd < 0) return;
    struct loop_info64 li;
    int r = getstatus(fd, &li);
    int e = errno;
    close(fd);
    if (r < 0 && e == ENXIO) return;
    usleep(50000);
  }
  CHECK(0, "autoclear did not unbind the device");
}

static int reopen_after_clear(int fd, const char *dev) {
  close(fd);
  wait_unbound(dev);
  fd = open(dev, O_RDWR | O_CLOEXEC);
  CHECK_OK(fd);
  return fd;
}

int main(void) {
  unsigned char *data = malloc(IMGSZ);
  for (size_t i = 0; i < IMGSZ; i++) data[i] = pat(i);
  int w = open(IMG, O_CREAT | O_TRUNC | O_WRONLY, 0644);
  CHECK_OK(w);
  CHECK(write(w, data, IMGSZ) == IMGSZ, "write backing");
  close(w);

  char dev[64], buf[256];
  int idx = lu_get_free(dev, sizeof(dev));
  CHECK_OK(idx);
  if (idx < 0) PARITY_DONE();

  int cfd = open("/dev/loop-control", O_RDWR | O_CLOEXEC);
  CHECK_OK(cfd);
  CHECK_ERRNO(ioctl(cfd, LOOP_CTL_ADD, idx), EEXIST);
  int high = ioctl(cfd, LOOP_CTL_ADD, 200);
  CHECK(high == 200, "ADD 200 returned %d", high);
  for (int t = 0; t < 100; t++) {  // a host udev may probe the new device for a moment
    if (ioctl(cfd, LOOP_CTL_REMOVE, 200) == 0 || errno != EBUSY) break;
    usleep(20000);
  }
  CHECK(lu_remove(200) == -1 && errno == ENODEV, "200 removed");

  int fd = open(dev, O_RDWR | O_CLOEXEC);
  CHECK_OK(fd);
  struct loop_info64 li;
  // Unbound device.
  CHECK_ERRNO(getstatus(fd, &li), ENXIO);
  CHECK_ERRNO(ioctl(fd, LOOP_CLR_FD, 0), ENXIO);
  CHECK(lu_size(fd) == 0, "size of unbound device %llu", (unsigned long long)lu_size(fd));

  // LOOP_CONFIGURE, read-only, offset and size limit.
  int back = open(IMG, O_RDONLY | O_CLOEXEC);
  CHECK_OK(back);
  CHECK_OK(lu_configure(fd, back, 4096, 65536, LO_FLAGS_READ_ONLY, 0, IMG));
  CHECK_ERRNO(lu_configure(fd, back, 0, 0, LO_FLAGS_READ_ONLY, 0, IMG), EBUSY);
  CHECK_ERRNO(ioctl(cfd, LOOP_CTL_REMOVE, idx), EBUSY);
  CHECK_OK(getstatus(fd, &li));
  CHECK(li.lo_number == (uint32_t)idx, "lo_number %u", li.lo_number);
  CHECK(li.lo_offset == 4096, "lo_offset %llu", (unsigned long long)li.lo_offset);
  CHECK(li.lo_sizelimit == 65536, "lo_sizelimit %llu", (unsigned long long)li.lo_sizelimit);
  CHECK(li.lo_flags & LO_FLAGS_READ_ONLY, "flags %x", li.lo_flags);
  CHECK(!(li.lo_flags & LO_FLAGS_AUTOCLEAR), "flags %x", li.lo_flags);
  CHECK(strcmp((char *)li.lo_file_name, IMG) == 0, "file name %s", li.lo_file_name);
  CHECK(lu_size(fd) == 65536, "size %llu", (unsigned long long)lu_size(fd));
  int ro = -1, ssz = -1;
  CHECK_OK(ioctl(fd, BLKROGET, &ro));
  CHECK(ro == 1, "BLKROGET %d", ro);
  CHECK_OK(ioctl(fd, BLKSSZGET, &ssz));
  CHECK(ssz == 512, "BLKSSZGET %d", ssz);
  CHECK_OK(ioctl(fd, BLKFLSBUF, 0));

  // read(2) and pread(2) on the device read the backing at lo_offset.
  unsigned char *got = malloc(65536 + 16);
  CHECK(pread(fd, got, 65536, 0) == 65536, "pread whole device");
  CHECK(memcmp(got, data + 4096, 65536) == 0, "device content");
  CHECK(pread(fd, got, 100, 65500) == 36, "pread across the end");
  CHECK(memcmp(got, data + 4096 + 65500, 36) == 0, "tail content");
  CHECK(pread(fd, got, 100, 65536) == 0, "pread at the end");
  CHECK(pread(fd, got, 200, 4093) == 200, "unaligned pread");
  CHECK(memcmp(got, data + 4096 + 4093, 200) == 0, "unaligned content");
  CHECK(write(fd, "x", 1) == -1, "write to a read-only device");
  // Observations that decide errnos (printed, not checked).
  {
    int rw = open(dev, O_RDWR);
    printf("OBSERVE open(O_RDWR) of a read-only bound device: %d errno %d\n", rw, rw < 0 ? errno : 0);
    if (rw >= 0) close(rw);
    errno = 0;
    int r = ioctl(fd, LOOP_SET_DIRECT_IO, 1);
    printf("OBSERVE LOOP_SET_DIRECT_IO 1: %d errno %d\n", r, r < 0 ? errno : 0);
    errno = 0;
    r = ioctl(fd, LOOP_SET_DIRECT_IO, 0);
    printf("OBSERVE LOOP_SET_DIRECT_IO 0: %d errno %d\n", r, r < 0 ? errno : 0);
  }

  // sysfs.
  char p[160];
  snprintf(p, sizeof(p), "/sys/block/loop%d/size", idx);
  CHECK(readfile(p, buf, sizeof(buf)) > 0 && strcmp(buf, "128\n") == 0, "size: %s", buf);
  snprintf(p, sizeof(p), "/sys/block/loop%d/ro", idx);
  CHECK(readfile(p, buf, sizeof(buf)) > 0 && strcmp(buf, "1\n") == 0, "ro: %s", buf);
  snprintf(p, sizeof(p), "/sys/block/loop%d/loop/backing_file", idx);
  CHECK(readfile(p, buf, sizeof(buf)) > 0 && strcmp(buf, IMG "\n") == 0, "backing_file: %s", buf);
  snprintf(p, sizeof(p), "/sys/block/loop%d/loop/offset", idx);
  CHECK(readfile(p, buf, sizeof(buf)) > 0 && strcmp(buf, "4096\n") == 0, "offset: %s", buf);
  snprintf(p, sizeof(p), "/sys/block/loop%d/loop/sizelimit", idx);
  CHECK(readfile(p, buf, sizeof(buf)) > 0 && strcmp(buf, "65536\n") == 0, "sizelimit: %s", buf);
  snprintf(p, sizeof(p), "/sys/block/loop%d/dev", idx);
  snprintf(p + 100, 40, "7:%d\n", idx);
  CHECK(readfile(p, buf, sizeof(buf)) > 0 && strcmp(buf, p + 100) == 0, "dev: %s", buf);
  snprintf(p, sizeof(p), "/sys/devices/virtual/block/loop%d/size", idx);
  CHECK(readfile(p, buf, sizeof(buf)) > 0 && strcmp(buf, "128\n") == 0, "virtual size: %s", buf);
  snprintf(p, sizeof(p), "/sys/block/loop%d/queue/read_ahead_kb", idx);
  CHECK(readfile(p, buf, sizeof(buf)) > 0, "read_ahead_kb readable");
  int ra = open(p, O_RDWR | O_CLOEXEC);
  CHECK_OK(ra);
  CHECK(write(ra, "128", 3) == 3, "write read_ahead_kb");
  close(ra);
  CHECK(readfile(p, buf, sizeof(buf)) > 0 && strcmp(buf, "128\n") == 0, "read_ahead_kb: %s", buf);
  snprintf(p, sizeof(p), "/sys/block/loop%d/queue/scheduler", idx);
  CHECK(readfile(p, buf, sizeof(buf)) > 0, "scheduler readable");
  snprintf(p, sizeof(p), "/sys/block/loop%d/queue/nr_requests", idx);
  CHECK(readfile(p, buf, sizeof(buf)) > 0, "nr_requests readable");
  snprintf(p, sizeof(p), "/sys/class/block/loop%d/mq/0/nr_tags", idx);
  CHECK(readfile(p, buf, sizeof(buf)) > 0, "nr_tags readable");

  // LOOP_SET_BLOCK_SIZE.
  CHECK_ERRNO(ioctl(fd, LOOP_SET_BLOCK_SIZE, 1000), EINVAL);
  CHECK_OK(ioctl(fd, LOOP_SET_BLOCK_SIZE, 4096));
  CHECK_OK(ioctl(fd, BLKSSZGET, &ssz));
  CHECK(ssz == 4096, "BLKSSZGET after SET_BLOCK_SIZE %d", ssz);

  // LOOP_CLR_FD.
  CHECK_OK(ioctl(fd, LOOP_CLR_FD, 0));
  fd = reopen_after_clear(fd, dev);
  CHECK_ERRNO(getstatus(fd, &li), ENXIO);
  CHECK(lu_size(fd) == 0, "size after CLR_FD");
  CHECK_ERRNO(ioctl(fd, LOOP_SET_BLOCK_SIZE, 4096), ENXIO);

  // Legacy LOOP_SET_FD + LOOP_SET_STATUS64; a read-only backing makes the
  // device read-only.
  CHECK_OK(ioctl(fd, LOOP_SET_FD, back));
  memset(&li, 0, sizeof(li));
  li.lo_offset = 8192;
  li.lo_sizelimit = 32768;
  strncpy((char *)li.lo_file_name, "legacy", LO_NAME_SIZE - 1);
  CHECK_OK(ioctl(fd, LOOP_SET_STATUS64, &li));
  CHECK_OK(getstatus(fd, &li));
  CHECK(li.lo_offset == 8192 && li.lo_sizelimit == 32768, "legacy offset/limit");
  CHECK(li.lo_flags & LO_FLAGS_READ_ONLY, "legacy flags %x", li.lo_flags);
  CHECK(lu_size(fd) == 32768, "legacy size %llu", (unsigned long long)lu_size(fd));
  CHECK(pread(fd, got, 512, 0) == 512 && memcmp(got, data + 8192, 512) == 0, "legacy content");
  CHECK_OK(ioctl(fd, LOOP_CLR_FD, 0));
  fd = reopen_after_clear(fd, dev);
  close(back);

  // AUTOCLEAR: the last close unbinds.
  back = open(IMG, O_RDONLY | O_CLOEXEC);
  CHECK_OK(lu_configure(fd, back, 0, 0, LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR, 4096, NULL));
  CHECK(lu_size(fd) == IMGSZ, "autoclear device size %llu", (unsigned long long)lu_size(fd));
  CHECK_OK(getstatus(fd, &li));
  CHECK(li.lo_flags & LO_FLAGS_AUTOCLEAR, "flags %x", li.lo_flags);
  close(back);
  close(fd);
  wait_unbound(dev);

  // The configuration apexd uses: a read-only backing file, no READ_ONLY flag,
  // AUTOCLEAR and DIRECT_IO, block size 4096, a crypt name; the device is
  // read-only because of the backing file.
  back = open(IMG, O_RDONLY | O_CLOEXEC);
  fd = open(dev, O_RDWR | O_CLOEXEC);
  {
    struct loop_config c;
    memset(&c, 0, sizeof(c));
    c.fd = back;
    c.block_size = 4096;
    c.info.lo_offset = 4096;
    c.info.lo_sizelimit = 65536;
    c.info.lo_flags = LO_FLAGS_AUTOCLEAR | LO_FLAGS_DIRECT_IO;
    strcpy((char *)c.info.lo_crypt_name, "apex:");
    CHECK_OK(ioctl(fd, LOOP_CONFIGURE, &c));
  }
  CHECK_OK(getstatus(fd, &li));
  CHECK(li.lo_flags & LO_FLAGS_READ_ONLY, "apexd flags %x", li.lo_flags);
  CHECK(li.lo_flags & LO_FLAGS_AUTOCLEAR, "apexd flags %x", li.lo_flags);
  // Linux 6.x does not keep lo_crypt_name.
  CHECK(li.lo_crypt_name[0] == 0, "crypt name %s", li.lo_crypt_name);
  CHECK(lu_size(fd) == 65536, "apexd size");
  CHECK_OK(ioctl(fd, BLKSSZGET, &ssz));
  CHECK(ssz == 4096, "apexd BLKSSZGET %d", ssz);
  CHECK(pread(fd, got, 4096, 4096) == 4096 && memcmp(got, data + 4096 + 4096, 4096) == 0, "apexd content");
  close(back);
  close(fd);
  wait_unbound(dev);

  // REMOVE once nothing holds the device.
  int removed = -1;
  for (int i = 0; i < 100 && removed < 0; i++) {
    removed = ioctl(cfd, LOOP_CTL_REMOVE, idx);
    if (removed < 0) usleep(50000);
  }
  CHECK_OK(removed);
  // Linux (up to 6.8 at least) creates a loop device when its node is opened
  // (loop_probe): observed, and cleaned up.
  int probe = open(dev, O_RDONLY);
  printf("OBSERVE open of a removed loop device: %d errno %d\n", probe, probe < 0 ? errno : 0);
  if (probe >= 0) {
    close(probe);
    ioctl(cfd, LOOP_CTL_REMOVE, idx);
  }
  unlink(dev);
  // loop0..7 exist at boot and the cases share the native host: put it back.
  if (idx < 8) ioctl(cfd, LOOP_CTL_ADD, idx);

  // Opening the node of a loop device that was never added creates it.
  snprintf(dev, sizeof(dev), "/dev/block/loop%d", 301);
  unlink(dev);
  CHECK_OK(mknod(dev, S_IFBLK | 0660, makedev(7, 301)));
  fd = open(dev, O_RDWR | O_CLOEXEC);
  CHECK_OK(fd);
  if (fd >= 0) {
    CHECK_ERRNO(getstatus(fd, &li), ENXIO);
    CHECK_ERRNO(ioctl(cfd, LOOP_CTL_ADD, 301), EEXIST);
    close(fd);
    removed = -1;
    for (int i = 0; i < 100 && removed < 0; i++) {
      removed = ioctl(cfd, LOOP_CTL_REMOVE, 301);
      if (removed < 0) usleep(50000);
    }
    CHECK_OK(removed);
  }
  unlink(dev);
  close(cfd);
  unlink(IMG);
  PARITY_DONE();
}
