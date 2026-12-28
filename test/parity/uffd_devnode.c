// /dev/userfaultfd and USERFAULTFD_IOC_NEW (ADR 0081; Linux 6.6
// userfaultfd_dev_ioctl). Skipped if the host has no such node.
#include "uffd.h"

int main(void) {
  int dev = open("/dev/userfaultfd", O_RDWR | O_CLOEXEC);
  if (dev < 0 && errno == ENOENT) SKIP("no /dev/userfaultfd");
  CHECK(dev >= 0, "open");
  if (dev < 0) PARITY_DONE();

  CHECK_ERRNO(ioctl(dev, USERFAULTFD_IOC_NEW, 1 << 30), EINVAL);
  CHECK_ERRNO(ioctl(dev, 0x1234, 0), EINVAL);
  int fd = ioctl(dev, USERFAULTFD_IOC_NEW, O_CLOEXEC | O_NONBLOCK);
  CHECK(fd >= 0, "IOC_NEW");
  if (fd >= 0) {
    struct uffdio_api api = {.api = UFFD_API, .features = UFFD_FEATURE_SIGBUS};
    CHECK_OK(ioctl(fd, UFFDIO_API, &api));
    char *p = anon(PG);
    CHECK_OK(madvise(p, PG, MADV_NOHUGEPAGE));
    CHECK_OK(uffd_register(fd, p, PG, NULL));
    sb_install();
    int v;
    CHECK(sb_read(p, &v), "SIGBUS on the context from the device");
    if (!sb_hit) {
      FILE *f = fopen("/proc/self/maps", "r");
      char line[256];
      while (f && fgets(line, sizeof(line), f)) printf("maps: %s", line);
      printf("p=%p\n", (void *)p);
    }
  }
  PARITY_DONE();
}
