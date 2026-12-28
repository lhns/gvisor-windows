// UFFDIO_REGISTER / UNREGISTER on private anonymous memory (ADR 0081; Linux
// 6.6 fs/userfaultfd.c userfaultfd_register).
#include "uffd.h"

int main(void) {
  int a = uffd_open(), b = uffd_open();
  char *p = anon(8 * PG);
  uint64_t ioctls = 0;
  uint64_t want = (1ULL << _UFFDIO_WAKE) | (1ULL << _UFFDIO_COPY) | (1ULL << _UFFDIO_ZEROPAGE);

  // Argument validation.
  struct uffdio_register r = {.range = {(uintptr_t)p, 8 * PG}, .mode = 0};
  CHECK_ERRNO(ioctl(a, UFFDIO_REGISTER, &r), EINVAL);  // no mode
  r.mode = 1ULL << 40;
  CHECK_ERRNO(ioctl(a, UFFDIO_REGISTER, &r), EINVAL);  // unknown mode
  r.mode = UFFDIO_REGISTER_MODE_MISSING;
  r.range.len = 0;
  CHECK_ERRNO(ioctl(a, UFFDIO_REGISTER, &r), EINVAL);
  CHECK_ERRNO(uffd_register(a, p + 1, PG, NULL), EINVAL);   // unaligned start
  CHECK_ERRNO(uffd_register(a, p, PG + 1, NULL), EINVAL);   // unaligned length

  // Register, and again (idempotent for the same context).
  CHECK_OK(uffd_register(a, p, 8 * PG, &ioctls));
  CHECK((ioctls & want) == want, "ioctls %llx", (unsigned long long)ioctls);
  CHECK_OK(uffd_register(a, p, 8 * PG, &ioctls));

  // Another context may not take any part of it.
  CHECK_ERRNO(uffd_register(b, p, 8 * PG, NULL), EBUSY);
  CHECK_ERRNO(uffd_register(b, p + 2 * PG, 2 * PG, NULL), EBUSY);

  // Unregister part: the rest stays registered, b can take the freed part.
  CHECK_OK(uffd_unregister(a, p + 2 * PG, 2 * PG));
  CHECK_OK(uffd_register(b, p + 2 * PG, 2 * PG, NULL));
  CHECK_ERRNO(uffd_register(a, p + 2 * PG, 2 * PG, NULL), EBUSY);
  CHECK_OK(uffd_unregister(b, p + 2 * PG, 2 * PG));
  CHECK_OK(uffd_register(a, p + 2 * PG, 2 * PG, NULL));
  CHECK_OK(uffd_unregister(a, p, 8 * PG));
  // Unregistering what is not registered is fine.
  CHECK_OK(uffd_unregister(a, p, 8 * PG));

  // A range with a hole in it is accepted when a vma starts it (6.6 does not
  // look for holes); one with no vma at all is EINVAL.
  char *q = anon(3 * PG);
  munmap(q + PG, PG);
  CHECK_OK(uffd_register(a, q, 3 * PG, NULL));
  CHECK_OK(uffd_unregister(a, q, 3 * PG));
  munmap(q, PG);
  munmap(q + 2 * PG, PG);
  CHECK_ERRNO(uffd_register(a, q, 3 * PG, NULL), EINVAL);

  // Only anonymous memory (here: a mapping of the test binary).
  int fd = open("/proc/self/exe", O_RDONLY);
  void *f = mmap(NULL, PG, PROT_READ, MAP_PRIVATE, fd, 0);
  CHECK(f != MAP_FAILED, "mmap exe");
  if (f != MAP_FAILED) CHECK_ERRNO(uffd_register(a, f, PG, NULL), EINVAL);
  PARITY_DONE();
}
