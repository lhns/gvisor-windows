// UFFDIO_COPY / ZEROPAGE / WAKE results and errnos (ADR 0081; Linux 6.6
// userfaultfd_copy, userfaultfd_zeropage, mm/userfaultfd.c mfill_atomic).
#include "uffd.h"

int main(void) {
  sb_install();
  int fd = uffd_open();
  char *p = anon(8 * PG);
  CHECK_OK(madvise(p, 8 * PG, MADV_NOHUGEPAGE));
  char *srcbuf = anon(5 * PG);
  char *src = srcbuf + 3;  // the source need not be aligned
  for (size_t i = 0; i < 4 * PG; i++) src[i] = (char)(i * 7 + 1);
  CHECK_OK(uffd_register(fd, p, 8 * PG, NULL));
  long long n;
  int v;

  // One page.
  CHECK(uffd_copy(fd, p + PG, src, PG, &n) == 0 && n == (long long)PG, "copy: n %lld", n);
  CHECK(!sb_read(p + PG + 10, &v) && v == (unsigned char)src[10], "content %d", v);
  CHECK(!sb_write(p + PG + 10, 'W'), "the copied page is writable");
  // Onto a present page: EEXIST, .copy = -EEXIST.
  CHECK_ERRNO(uffd_copy(fd, p + PG, src, PG, &n), EEXIST);
  CHECK(n == -EEXIST, ".copy = %lld", n);
  // Two pages.
  CHECK(uffd_copy(fd, p + 2 * PG, src, 2 * PG, &n) == 0 && n == (long long)(2 * PG), "copy 2: n %lld", n);
  CHECK(!sb_read(p + 3 * PG + 5, &v) && v == (unsigned char)src[PG + 5], "second page content");
  // Partial: page 0 is missing, page 1 is present. One page is copied, the
  // call reports EAGAIN with the byte count.
  CHECK_ERRNO(uffd_copy(fd, p, src, 2 * PG, &n), EAGAIN);
  CHECK(n == (long long)PG, ".copy = %lld", n);
  CHECK(!sb_read(p + 9, &v) && v == (unsigned char)src[9], "page 0 filled");

  // Argument validation; nothing is written to .copy.
  struct uffdio_copy c = {.dst = (uintptr_t)(p + 4 * PG), .src = (uintptr_t)src, .len = PG, .mode = 1ULL << 40, .copy = 0x7777};
  CHECK_ERRNO(ioctl(fd, UFFDIO_COPY, &c), EINVAL);
  CHECK(c.copy == 0x7777, ".copy = %lld", (long long)c.copy);
  CHECK_ERRNO(uffd_copy(fd, p + 4 * PG + 1, src, PG, NULL), EINVAL);
  CHECK_ERRNO(uffd_copy(fd, p + 4 * PG, src, 0, NULL), EINVAL);
  CHECK_ERRNO(uffd_copy(fd, p + 4 * PG, src, PG + 1, NULL), EINVAL);

  // Not registered: ENOENT.
  char *q = anon(2 * PG);
  CHECK_ERRNO(uffd_copy(fd, q, src, PG, &n), ENOENT);
  CHECK(n == -ENOENT, ".copy = %lld", n);

  // MADV_DONTNEED makes the page missing: copy works again.
  CHECK_OK(madvise(p + PG, PG, MADV_DONTNEED));
  CHECK(uffd_copy(fd, p + PG, src + PG, PG, &n) == 0 && n == (long long)PG, "copy after DONTNEED");
  CHECK(!sb_read(p + PG, &v) && v == (unsigned char)src[PG], "content after DONTNEED");

  // ZEROPAGE.
  CHECK(uffd_zero(fd, p + 5 * PG, PG, &n) == 0 && n == (long long)PG, "zeropage: n %lld", n);
  CHECK(!sb_read(p + 5 * PG + 100, &v) && v == 0, "zero page reads %d", v);
  CHECK(!sb_write(p + 5 * PG + 100, 'z'), "zero page is writable");
  CHECK_ERRNO(uffd_zero(fd, p + 5 * PG, PG, &n), EEXIST);
  CHECK(n == -EEXIST, ".zeropage = %lld", n);
  CHECK_ERRNO(uffd_zero(fd, q, PG, &n), ENOENT);
  CHECK(n == -ENOENT, ".zeropage = %lld", n);
  CHECK_ERRNO(uffd_zero(fd, p + 6 * PG, 0, NULL), EINVAL);

  // WAKE validates the range and does nothing else.
  struct uffdio_range w = {(uintptr_t)(p + 6 * PG), PG};
  CHECK_OK(ioctl(fd, UFFDIO_WAKE, &w));
  struct uffdio_range wu = {(uintptr_t)(p + 6 * PG) + 1, PG};
  CHECK_ERRNO(ioctl(fd, UFFDIO_WAKE, &wu), EINVAL);
  struct uffdio_range w0 = {(uintptr_t)(p + 6 * PG), 0};
  CHECK_ERRNO(ioctl(fd, UFFDIO_WAKE, &w0), EINVAL);

  // After UNREGISTER the range is no longer a target.
  CHECK_OK(uffd_unregister(fd, p, 8 * PG));
  CHECK_ERRNO(uffd_copy(fd, p + 6 * PG, src, PG, &n), ENOENT);
  PARITY_DONE();
}
