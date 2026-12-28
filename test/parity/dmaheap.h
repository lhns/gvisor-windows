// Helpers for the dma-buf heap cases: the uapi of Linux 6.6
// include/uapi/linux/dma-heap.h and dma-buf.h, and heap/buffer setup.
#ifndef DMAHEAP_H
#define DMAHEAP_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <fcntl.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "parity.h"

struct dh_alloc {
  uint64_t len;
  uint32_t fd;
  uint32_t fd_flags;
  uint64_t heap_flags;
};
#define DH_ALLOC _IOWR('H', 0, struct dh_alloc)

struct dh_sync {
  uint64_t flags;
};
#define DH_SYNC_READ (1 << 0)
#define DH_SYNC_WRITE (2 << 0)
#define DH_SYNC_RW (DH_SYNC_READ | DH_SYNC_WRITE)
#define DH_SYNC_START (0 << 2)
#define DH_SYNC_END (1 << 2)
#define DH_IOCTL_SYNC _IOW('b', 0, struct dh_sync)
#define DH_SET_NAME_A _IOW('b', 1, uint32_t)
#define DH_SET_NAME_B _IOW('b', 1, uint64_t)

#define DH_PAGE 4096

static int dh_open_heap(void) {
  int fd = open("/dev/dma_heap/system", O_RDWR);
  if (fd < 0 && errno == ENOENT) SKIP("no /dev/dma_heap/system natively");
  return fd;
}

// dh_alloc_fd allocates len bytes with O_RDWR|O_CLOEXEC; -1 on failure.
static int dh_alloc_fd(int heap, uint64_t len, uint32_t fd_flags) {
  struct dh_alloc a = {.len = len, .fd_flags = fd_flags};
  if (ioctl(heap, DH_ALLOC, &a) < 0) return -1;
  return (int)a.fd;
}

#endif
