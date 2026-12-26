// LOOP_CTL_ADD return values, as apexd's PreAllocateLoopDevices sees them
// (ioctl < 0 && errno != EEXIST is a failure): the raw syscall result must be
// the index, or exactly -EEXIST, never anything else. Ids 700.. are far above
// the loop devices of the host; 0..7 exist at boot.
#define _GNU_SOURCE
#include <sys/syscall.h>

#include "loop_util.h"

// The raw register result, before libc turns -4095..-1 into errno.
static long raw_ioctl(int fd, unsigned long req, unsigned long arg) {
#ifdef __x86_64__
  long ret;
  __asm__ volatile("syscall" : "=a"(ret) : "0"((long)SYS_ioctl), "D"((long)fd), "S"(req), "d"(arg)
                   : "rcx", "r11", "memory");
  return ret;
#else
  long r = syscall(SYS_ioctl, fd, req, arg);
  return r < 0 ? -errno : r;
#endif
}

#define RAW(want, expr)                                                      \
  do {                                                                       \
    long r_ = (expr);                                                        \
    printf("OBS %s -> %ld (want %ld)\n", #expr, r_, (long)(want));           \
    if (r_ != (long)(want)) {                                                \
      printf("FAIL %s:%d: %s: raw result %ld, want %ld\n", __FILE__, __LINE__, #expr, r_, \
             (long)(want));                                                  \
      parity_failed = 1;                                                     \
    }                                                                        \
  } while (0)

#define BASE 700

int main(void) {
  int c = open("/dev/loop-control", O_RDWR | O_CLOEXEC);
  CHECK_OK(c);
  if (c < 0) PARITY_DONE();
  for (int pass = 0; pass < 2; pass++)
    for (int i = 0; i < 8; i++)
      RAW(pass == 0 ? BASE + i : -EEXIST, raw_ioctl(c, LOOP_CTL_ADD, BASE + i));
  // libc view of the same.
  CHECK_ERRNO(ioctl(c, LOOP_CTL_ADD, BASE), EEXIST);
  for (int i = 0; i < 8; i++) {
    long r;  // a host udev may probe a new device for a moment: EBUSY
    for (int t = 0; t < 100 && (r = raw_ioctl(c, LOOP_CTL_REMOVE, BASE + i)) == -EBUSY; t++) usleep(20000);
    RAW(0, r);
  }

  // A booted kernel has loop0..7 (loop_init, max_loop default 8): ADD gives
  // EEXIST, as apexd's PreAllocateLoopDevices expects, and they are in sysfs.
  for (int i = 0; i < 8; i++) {
    RAW(-EEXIST, raw_ioctl(c, LOOP_CTL_ADD, i));
    char sp[64];
    snprintf(sp, sizeof sp, "/sys/block/loop%d", i);
    CHECK(access(sp, F_OK) == 0, "%s missing", sp);
  }
  // GET_FREE returns the first unbound device: every lower one is bound.
  long fr = raw_ioctl(c, LOOP_CTL_GET_FREE, 0);
  CHECK(fr >= 0 && fr <= 8, "GET_FREE returned %ld", fr);
  for (long i = 0; i <= fr; i++) {
    char dp[64];
    snprintf(dp, sizeof dp, "/dev/loop%ld", i);
    if (access(dp, F_OK) != 0) {
      mkdir("/tmp/x", 0755);
      snprintf(dp, sizeof dp, "/tmp/x/gf%ld", i);
      mknod(dp, S_IFBLK | 0660, makedev(7, i));
    }
    int d = open(dp, O_RDONLY);
    struct loop_info64 li;
    memset(&li, 0, sizeof li);
    int r = d >= 0 ? ioctl(d, LOOP_GET_STATUS64, &li) : -2;
    int e = errno;
    if (d >= 0) close(d);
    if (i < fr) CHECK(r == 0, "device %ld below the free one is not bound (r %d errno %d)", i, r, e);
    else CHECK(r == -1 && e == ENXIO, "free device %ld: r %d errno %d", i, r, e);
  }

  // An id created by opening its node first.
  mkdir("/tmp/x", 0755);
  char p[64];
  snprintf(p, sizeof p, "/tmp/x/loop%d", BASE + 10);
  CHECK_OK(mknod(p, S_IFBLK | 0660, makedev(7, BASE + 10)));
  int fd = open(p, O_RDONLY);
  int e = errno;
  printf("OBS open of a loop node that does not exist yet: %d errno %d\n", fd, fd < 0 ? e : 0);
  if (fd >= 0) {
    RAW(-EEXIST, raw_ioctl(c, LOOP_CTL_ADD, BASE + 10));
    close(fd);
  } else {
    RAW(BASE + 10, raw_ioctl(c, LOOP_CTL_ADD, BASE + 10));
  }
  raw_ioctl(c, LOOP_CTL_REMOVE, BASE + 10);
  PARITY_DONE();
}
