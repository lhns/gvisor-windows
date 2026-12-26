// /dev/hw_random (misc 10:183): Android's prng_seeder reads it and hangs
// without it. Linux (drivers/char/hw_random/core.c): reads return bytes of the
// current hwrng, there is no write op (EINVAL), and with no hwrng the read
// fails (ENODEV). The Sentry behaves as a machine that has a working hwrng,
// so under runsc the reads must work; a native host without one is checked
// for the ENODEV instead (it has no source, as on the CI runners).
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "parity.h"

static int is_gvisor(void) {
  struct utsname u;
  uname(&u);
  return strstr(u.release, "gvisor") != NULL;
}

static int native_has_rng(void) {
  char b[64] = "";
  int fd = open("/sys/class/misc/hw_random/rng_current", O_RDONLY);
  if (fd < 0) return 0;
  ssize_t n = read(fd, b, sizeof(b) - 1);
  close(fd);
  return n > 0 && strncmp(b, "none", 4) != 0;
}

static int read_full(int fd, unsigned char* b, int n) {
  int got = 0;
  while (got < n) {
    ssize_t r = read(fd, b + got, n - got);
    if (r <= 0) return -1;
    got += r;
  }
  return got;
}

int main(void) {
  umask(0);
  mkdir("/m", 0755);
  CHECK_OK(mount("tmpfs", "/m", "tmpfs", 0, ""));
  CHECK_OK(mknod("/m/hwrng", S_IFCHR | 0666, makedev(10, 183)));

  if (!is_gvisor() && !native_has_rng()) {
    // The device exists but has no source: reads fail with ENODEV.
    int fd = open("/m/hwrng", O_RDONLY);
    CHECK(fd >= 0, "no hwrng: open");
    if (fd >= 0) {
      char c;
      CHECK_ERRNO(read(fd, &c, 1), ENODEV);
      close(fd);
    }
    PARITY_DONE();
  }

  int fd = open("/m/hwrng", O_RDONLY);
  CHECK(fd >= 0, "open");
  if (fd < 0) PARITY_DONE();
  unsigned char a[64], b[64], zero[64] = {0};
  CHECK(read_full(fd, a, sizeof(a)) == 64, "read 64");
  CHECK(read_full(fd, b, sizeof(b)) == 64, "read 64 again");
  CHECK(memcmp(a, zero, 64) != 0, "all zero");
  CHECK(memcmp(a, b, 64) != 0, "two reads equal");
  unsigned char one;
  CHECK(read_full(fd, &one, 1) == 1, "read 1");
  close(fd);

  fd = open("/m/hwrng", O_WRONLY);
  CHECK(fd >= 0, "open for write");
  if (fd >= 0) {
    CHECK_ERRNO(write(fd, "x", 1), EINVAL);
    close(fd);
  }
  PARITY_DONE();
}
