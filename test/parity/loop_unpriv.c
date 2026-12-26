// Loop devices without privilege (ADR 0078), natively decided: /dev/loop-control
// and the loop ioctls under uid 65534, uid 0 without CAP_SYS_ADMIN, and root of
// a user namespace. Linux has no capability check in loop-control; the node's
// mode decides. Device ioctls depend on how the device was opened (write mode)
// or on capable(CAP_SYS_ADMIN) in the initial user namespace (BLKFLSBUF).
#define _GNU_SOURCE
#include <sys/mount.h>

#include "loop_util.h"
#include "unpriv_util.h"

#define D "/tmp/ud"
#define IMGSZ (64 * 1024)

static int base;  // first loop index of this leg's three devices

// A host udev may probe a new loop device for a moment: REMOVE is EBUSY then.
static int ctl_remove(int c, int id) {
  int r = -1;
  for (int t = 0; t < 100; t++) {
    r = ioctl(c, LOOP_CTL_REMOVE, id);
    if (r == 0 || errno != EBUSY) break;
    usleep(20000);
  }
  return r;
}

static void devpath(char *p, size_t n, int idx) { snprintf(p, n, D "/loop%d", idx); }

static void body(void) {
  char p0[64], p1[64], p2[64];
  devpath(p0, sizeof p0, base);
  devpath(p1, sizeof p1, base + 1);
  devpath(p2, sizeof p2, base + 2);

  int c = open(D "/ctl", O_RDWR | O_CLOEXEC);
  OP(0, c);
  int id = 300 + leg;
  OP(0, ioctl(c, LOOP_CTL_GET_FREE));
  OP(0, ioctl(c, LOOP_CTL_ADD, id));
  OP(EEXIST, ioctl(c, LOOP_CTL_ADD, id));
  OP(0, ctl_remove(c, id));
  OP(ENODEV, ioctl(c, LOOP_CTL_REMOVE, id));
  close(c);

  int back = open(D "/img", O_RDONLY | O_CLOEXEC);
  OP(0, back);

  // Device 0: bound with a writable open, probed through a read-only open too.
  int rw = open(p0, O_RDWR | O_CLOEXEC), ro = open(p0, O_RDONLY | O_CLOEXEC);
  OP(0, rw);
  OP(0, ro);
  struct loop_info64 li;
  memset(&li, 0, sizeof li);
  OP(0, lu_configure(rw, back, 0, 0, 0, 0, "x"));
  OP(0, ioctl(rw, LOOP_GET_STATUS64, &li));
  OP(0, ioctl(ro, LOOP_GET_STATUS64, &li));
  uint64_t sz = 0;
  OP(0, ioctl(ro, BLKGETSIZE64, &sz));
  CHECK(sz == IMGSZ, "BLKGETSIZE64 %llu", (unsigned long long)sz);
  OP(0, ioctl(rw, LOOP_SET_STATUS64, &li));
  OP(EPERM, ioctl(ro, LOOP_SET_STATUS64, &li));
  OP(0, ioctl(rw, LOOP_SET_BLOCK_SIZE, 4096));
  OP(EPERM, ioctl(ro, LOOP_SET_BLOCK_SIZE, 4096));
  OP(EACCES, ioctl(rw, BLKFLSBUF, 0));
  OP(EACCES, ioctl(ro, BLKFLSBUF, 0));
  OP(EBUSY, ioctl(rw, LOOP_SET_FD, back));
  OP(0, ioctl(rw, LOOP_CLR_FD, 0));  // ro is open too: the clear is deferred
  close(ro);
  close(rw);

  // Device 1: configured and cleared through a read-only open.
  ro = open(p1, O_RDONLY | O_CLOEXEC);
  OP(0, ro);
  OP(0, ioctl(ro, LOOP_SET_FD, back));
  OP(0, ioctl(ro, LOOP_CLR_FD, 0));
  close(ro);

  // Device 2: the legacy path, one open.
  rw = open(p2, O_RDWR | O_CLOEXEC);
  OP(0, rw);
  OP(0, ioctl(rw, LOOP_SET_FD, back));
  OP(0, ioctl(rw, LOOP_SET_STATUS64, &li));
  OP(0, ioctl(rw, LOOP_CLR_FD, 0));
  // A host udev probing the device defers the clear to its close.
  for (int t = 0; t < 100 && ioctl(rw, LOOP_GET_STATUS64, &li) == 0; t++) usleep(20000);
  OP(ENXIO, ioctl(rw, LOOP_GET_STATUS64, &li));
  close(rw);
}

static void cleanup(int first) {
  int c = open(D "/ctl", O_RDWR);
  for (int i = first; i < first + 3; i++) {
    char p[64];
    devpath(p, sizeof p, i);
    for (int t = 0; t < 100; t++) {  // deferred clears finish at the last close
      int fd = open(p, O_RDWR);
      if (fd >= 0) {
        ioctl(fd, LOOP_CLR_FD, 0);
        close(fd);
      }
      if (ioctl(c, LOOP_CTL_REMOVE, i) == 0) break;
      usleep(20000);
    }
  }
  close(c);
}

int main(void) {
  CHECK_OK(mkdir(D, 0755));
  CHECK_OK(mount("tmpfs", D, "tmpfs", 0, ""));
  CHECK_OK(mknod(D "/ctl", S_IFCHR | 0666, makedev(10, 237)));
  chmod(D "/ctl", 0666);
  int w = open(D "/img", O_CREAT | O_WRONLY, 0644);
  CHECK_OK(w);
  CHECK_OK(ftruncate(w, IMGSZ));
  close(w);
  int c = open(D "/ctl", O_RDWR);
  CHECK_OK(c);
  if (c < 0) PARITY_DONE();
  for (int l = 0; l < NLEGS; l++) {
    base = 80 + 10 * l;
    for (int i = 0; i < 3; i++) {
      char p[64];
      CHECK(ioctl(c, LOOP_CTL_ADD, base + i) == base + i, "add %d", base + i);
      devpath(p, sizeof p, base + i);
      CHECK_OK(mknod(p, S_IFBLK | 0666, makedev(7, base + i)));
      chmod(p, 0666);
    }
    run_leg(l, body);
    cleanup(base);
  }
  PARITY_DONE();
}
