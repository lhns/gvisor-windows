// Loop device helpers shared by the loop_* and ext4_* cases.
#ifndef LOOP_UTIL_H
#define LOOP_UTIL_H

#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/loop.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include "parity.h"

// lu_get_free returns the index of a free loop device from /dev/loop-control
// (creating it) and makes the block node /dev/block/loopN for it, as apexd does.
static int lu_get_free(char *path, size_t n) {
  mkdir("/dev/block", 0755);
  int cfd = open("/dev/loop-control", O_RDWR | O_CLOEXEC);
  if (cfd < 0) return -1;
  int idx = ioctl(cfd, LOOP_CTL_GET_FREE);
  close(cfd);
  if (idx < 0) return -1;
  snprintf(path, n, "/dev/block/loop%d", idx);
  unlink(path);
  if (mknod(path, S_IFBLK | 0660, makedev(7, idx)) < 0) return -1;
  return idx;
}

static int lu_remove(int idx) {
  int cfd = open("/dev/loop-control", O_RDWR | O_CLOEXEC);
  if (cfd < 0) return -1;
  int r = ioctl(cfd, LOOP_CTL_REMOVE, idx);
  close(cfd);
  return r;
}

static int lu_configure(int devfd, int backfd, uint64_t off, uint64_t lim,
                        uint32_t flags, uint32_t blksz, const char *name) {
  struct loop_config c;
  memset(&c, 0, sizeof(c));
  c.fd = backfd;
  c.block_size = blksz;
  c.info.lo_offset = off;
  c.info.lo_sizelimit = lim;
  c.info.lo_flags = flags;
  if (name) strncpy((char *)c.info.lo_file_name, name, LO_NAME_SIZE - 1);
  return ioctl(devfd, LOOP_CONFIGURE, &c);
}

static uint64_t lu_size(int devfd) {
  uint64_t s = ~0ull;
  if (ioctl(devfd, BLKGETSIZE64, &s) < 0) return ~0ull;
  return s;
}

#endif
