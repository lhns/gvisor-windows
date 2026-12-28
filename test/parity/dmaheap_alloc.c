// /dev/dma_heap/system (ADR 0083), the heap side: DMA_HEAP_IOCTL_ALLOC as Linux
// 6.6 drivers/dma-buf/dma-heap.c (dma_heap_ioctl, dma_heap_ioctl_allocate).
// Only exposed with --binder.
// parity-runsc-flags: --binder
#define _GNU_SOURCE
#include "dmaheap.h"

static void ioctl_shapes(int heap) {
  struct dh_alloc a;

  // Only _IOC_NR picks the command: another magic with nr 0 allocates.
  memset(&a, 0, sizeof(a));
  a.len = 1;
  a.fd_flags = O_RDWR | O_CLOEXEC;
  CHECK_OK(ioctl(heap, _IOWR('X', 0, struct dh_alloc), &a));
  CHECK(a.fd > 2, "nr-0 with another magic: fd %u", a.fd);
  if (a.fd > 2) close(a.fd);

  // nr >= 1 is EINVAL (the table has one entry), not ENOTTY.
  memset(&a, 0, sizeof(a));
  a.len = 1;
  CHECK_ERRNO(ioctl(heap, _IOWR('H', 1, struct dh_alloc), &a), EINVAL);
  CHECK_ERRNO(ioctl(heap, _IO('H', 200), &a), EINVAL);

  // A smaller argument struct: the kernel copies in only that many bytes and
  // zero-fills the rest (heap_flags 0), and copies out only that many.
  uint64_t small[2] = {1, 0};  // len, fd=0, fd_flags=0
  CHECK_OK(ioctl(heap, _IOWR('H', 0, small), small));
  int fd = (int)(small[1] & 0xffffffff);
  CHECK(fd > 2, "small struct: fd %d", fd);
  if (fd > 2) {
    CHECK(lseek(fd, 0, SEEK_END) == DH_PAGE, "small struct: size");
    close(fd);
  }

  // No _IOC_WRITE: the input is all zero, so len is 0.
  memset(&a, 0, sizeof(a));
  a.len = 1;
  CHECK_ERRNO(ioctl(heap, _IOR('H', 0, struct dh_alloc), &a), EINVAL);

  // No _IOC_READ: the fd is created but not copied back.
  memset(&a, 0, sizeof(a));
  a.len = 1;
  CHECK_OK(ioctl(heap, _IOW('H', 0, struct dh_alloc), &a));
  CHECK(a.fd == 0, "no OUT bit: fd written back (%u)", a.fd);
}

int main(void) {
  int heap = dh_open_heap();
  CHECK(heap >= 0, "open heap");
  if (heap < 0) PARITY_DONE();

  struct stat st;
  CHECK_OK(stat("/dev/dma_heap/system", &st));
  CHECK(S_ISCHR(st.st_mode), "node is not a char device");

  // nonseekable_open, and no read/write ops.
  CHECK_ERRNO(lseek(heap, 0, SEEK_SET), ESPIPE);
  char c = 0;
  CHECK_ERRNO(read(heap, &c, 1), EINVAL);
  CHECK_ERRNO(write(heap, &c, 1), EINVAL);

  // Sizes are page-rounded.
  static const struct {
    uint64_t len, want;
  } sizes[] = {{1, 4096}, {4095, 4096}, {4096, 4096}, {4097, 8192},
               {3 * 4096, 3 * 4096}, {1 << 20, 1 << 20}, {(1 << 20) + 1, (1 << 20) + 4096}};
  for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
    int fd = dh_alloc_fd(heap, sizes[i].len, O_RDWR | O_CLOEXEC);
    CHECK(fd >= 0, "alloc %llu", (unsigned long long)sizes[i].len);
    if (fd < 0) continue;
    CHECK(lseek(fd, 0, SEEK_END) == (off_t)sizes[i].want, "alloc %llu: size",
          (unsigned long long)sizes[i].len);
    close(fd);
  }

  // len 0 and lengths that wrap PAGE_ALIGN to 0. (A length above the machine's
  // memory makes Linux allocate until it fails: not run natively.)
  struct dh_alloc a;
  memset(&a, 0, sizeof(a));
  CHECK_ERRNO(ioctl(heap, DH_ALLOC, &a), EINVAL);
  memset(&a, 0, sizeof(a));
  a.len = UINT64_MAX;
  a.fd_flags = O_RDWR | O_CLOEXEC;
  CHECK_ERRNO(ioctl(heap, DH_ALLOC, &a), EINVAL);
  a.len = UINT64_MAX - 4094;
  CHECK_ERRNO(ioctl(heap, DH_ALLOC, &a), EINVAL);

  // Argument validation.
  memset(&a, 0, sizeof(a));
  a.len = 1;
  a.fd = 3;
  a.fd_flags = O_RDWR | O_CLOEXEC;
  CHECK_ERRNO(ioctl(heap, DH_ALLOC, &a), EINVAL);
  memset(&a, 0, sizeof(a));
  a.len = 1;
  a.fd_flags = O_RDWR | O_NONBLOCK;
  CHECK_ERRNO(ioctl(heap, DH_ALLOC, &a), EINVAL);
  a.fd_flags = O_RDWR | O_CLOEXEC | 0x80000000u;
  CHECK_ERRNO(ioctl(heap, DH_ALLOC, &a), EINVAL);
  a.fd_flags = O_RDWR | O_CLOEXEC;
  a.heap_flags = 1;
  CHECK_ERRNO(ioctl(heap, DH_ALLOC, &a), EINVAL);
  a.heap_flags = 1ull << 40;
  CHECK_ERRNO(ioctl(heap, DH_ALLOC, &a), EINVAL);

  // O_CLOEXEC is honoured, and the access mode becomes the file's.
  int fd = dh_alloc_fd(heap, 1, O_RDWR | O_CLOEXEC);
  CHECK(fd >= 0, "alloc cloexec");
  if (fd >= 0) {
    CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC, "cloexec not set");
    CHECK((fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDWR, "accmode rdwr");
    close(fd);
  }
  fd = dh_alloc_fd(heap, 1, O_RDWR);
  CHECK(fd >= 0, "alloc no cloexec");
  if (fd >= 0) {
    CHECK(fcntl(fd, F_GETFD) == 0, "cloexec set");
    close(fd);
  }
  fd = dh_alloc_fd(heap, 1, O_RDONLY);
  CHECK(fd >= 0, "alloc rdonly");
  if (fd >= 0) {
    CHECK((fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY, "accmode rdonly");
    close(fd);
  }
  fd = dh_alloc_fd(heap, 1, O_WRONLY);
  CHECK(fd >= 0, "alloc wronly");
  if (fd >= 0) close(fd);

  // The buffer is an S_IFREG, mode 0777 file of the (rounded) size.
  fd = dh_alloc_fd(heap, 5000, O_RDWR | O_CLOEXEC);
  CHECK(fd >= 0, "alloc for fstat");
  if (fd >= 0) {
    CHECK_OK(fstat(fd, &st));
    CHECK(S_ISREG(st.st_mode), "dma-buf mode %o", st.st_mode);
    CHECK((st.st_mode & 0777) == 0777, "dma-buf perms %o", st.st_mode & 0777);
    CHECK(st.st_size == 8192, "dma-buf st_size %lld", (long long)st.st_size);
    close(fd);
  }

  ioctl_shapes(heap);

  // Many buffers at once, and a second open of the heap.
  int fds[64];
  for (int i = 0; i < 64; i++) fds[i] = dh_alloc_fd(heap, 1 << 16, O_RDWR | O_CLOEXEC);
  for (int i = 0; i < 64; i++) {
    CHECK(fds[i] >= 0, "alloc %d of 64", i);
    if (fds[i] >= 0) close(fds[i]);
  }
  int heap2 = open("/dev/dma_heap/system", O_RDONLY);
  CHECK(heap2 >= 0, "second open O_RDONLY");
  if (heap2 >= 0) {
    fd = dh_alloc_fd(heap2, 1, O_RDWR | O_CLOEXEC);
    CHECK(fd >= 0, "alloc via O_RDONLY heap fd");
    if (fd >= 0) close(fd);
    close(heap2);
  }
  close(heap);
  PARITY_DONE();
}
