// userfaultfd(2) and UFFDIO_API (ADR 0081; Linux 6.6 fs/userfaultfd.c).
#include "uffd.h"

#define SIGBUS_BIT UFFD_FEATURE_SIGBUS

int main(void) {
  // Unknown flags: EINVAL.
  CHECK_ERRNO(uffd_new(1 << 30), EINVAL);

  long fd = uffd_new(O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY);
  CHECK(fd >= 0, "userfaultfd");
  if (fd < 0) PARITY_DONE();

  char link[64], target[128];
  snprintf(link, sizeof(link), "/proc/self/fd/%ld", fd);
  ssize_t n = readlink(link, target, sizeof(target) - 1);
  CHECK(n > 0, "readlink");
  if (n > 0) {
    target[n] = 0;
    CHECK(strcmp(target, "anon_inode:[userfaultfd]") == 0, "fd link %s", target);
  }

  // Everything but UFFDIO_API fails before the handshake.
  struct uffdio_register reg = {.range = {PG, PG}, .mode = UFFDIO_REGISTER_MODE_MISSING};
  CHECK_ERRNO(ioctl(fd, UFFDIO_REGISTER, &reg), EINVAL);
  struct uffdio_range rng = {PG, PG};
  CHECK_ERRNO(ioctl(fd, UFFDIO_UNREGISTER, &rng), EINVAL);
  CHECK_ERRNO(ioctl(fd, UFFDIO_WAKE, &rng), EINVAL);
  struct uffdio_zeropage zp = {.range = {PG, PG}};
  CHECK_ERRNO(ioctl(fd, UFFDIO_ZEROPAGE, &zp), EINVAL);
  char buf[64];
  CHECK_ERRNO(read(fd, buf, sizeof(struct uffd_msg)), EINVAL);
  struct pollfd pfd = {.fd = (int)fd, .events = POLLIN};
  CHECK(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLERR), "poll before API: revents %x", pfd.revents);

  // A bad API number or an unknown feature is EINVAL and leaves the context
  // uninitialized.
  struct uffdio_api bad = {.api = 0x55, .features = 0};
  CHECK_ERRNO(ioctl(fd, UFFDIO_API, &bad), EINVAL);
  struct uffdio_api unk = {.api = UFFD_API, .features = 1ULL << 60};
  CHECK_ERRNO(ioctl(fd, UFFDIO_API, &unk), EINVAL);
  CHECK_ERRNO(ioctl(fd, UFFDIO_REGISTER, &reg), EINVAL);

  // features=0 succeeds (ART's probe); the kernel reports what it has.
  struct uffdio_api api = {.api = UFFD_API, .features = 0};
  CHECK_OK(ioctl(fd, UFFDIO_API, &api));
  CHECK(api.features & SIGBUS_BIT, "features %llx lack SIGBUS", (unsigned long long)api.features);
  uint64_t want = (1ULL << _UFFDIO_API) | (1ULL << _UFFDIO_REGISTER) | (1ULL << _UFFDIO_UNREGISTER);
  CHECK((api.ioctls & want) == want, "ioctls %llx", (unsigned long long)api.ioctls);

  // A second handshake is EINVAL.
  struct uffdio_api again = {.api = UFFD_API, .features = SIGBUS_BIT};
  CHECK_ERRNO(ioctl(fd, UFFDIO_API, &again), EINVAL);

  // Initialized, non-blocking, nothing queued: short read EINVAL, else EAGAIN,
  // and poll reports nothing.
  CHECK_ERRNO(read(fd, buf, sizeof(struct uffd_msg) - 1), EINVAL);
  CHECK_ERRNO(read(fd, buf, sizeof(struct uffd_msg)), EAGAIN);
  pfd.revents = 0;
  CHECK(poll(&pfd, 1, 0) == 0, "poll after API: revents %x", pfd.revents);
  close(fd);

  // A fresh context with SIGBUS requested.
  int fd2 = uffd_open();
  void *p = anon(PG);
  // ZEROPAGE: bad mode on an unregistered aligned range is EINVAL before
  // anything is written to .zeropage (ART's trylock probe relies on it).
  struct uffdio_zeropage z = {.range = {(uintptr_t)p, PG}, .mode = 1ULL << 63, .zeropage = 0};
  CHECK_ERRNO(ioctl(fd2, UFFDIO_ZEROPAGE, &z), EINVAL);
  CHECK(z.zeropage == 0, ".zeropage = %lld", (long long)z.zeropage);
  // Unaligned start is EINVAL too.
  struct uffdio_zeropage z2 = {.range = {(uintptr_t)p + 1, PG}, .mode = 0, .zeropage = 0};
  CHECK_ERRNO(ioctl(fd2, UFFDIO_ZEROPAGE, &z2), EINVAL);
  CHECK(z2.zeropage == 0, ".zeropage = %lld", (long long)z2.zeropage);
  PARITY_DONE();
}
