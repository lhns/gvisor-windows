// A missing page in a registered range raises SIGBUS (ADR 0081; Linux 6.6
// SIGBUS mode): BUS_ADRERR and the exact address; syscalls get EFAULT; pages
// already there do not fault.
#include "uffd.h"

int main(void) {
  sb_install();
  int fd = uffd_open();
  char *p = anon(8 * PG);
  // As ART does: without it the Sentry fills the 2 MiB around a touched page.
  CHECK_OK(madvise(p, 8 * PG, MADV_NOHUGEPAGE));
  p[0] = 'a';  // page 0 present before the registration
  CHECK_OK(uffd_register(fd, p, 8 * PG, NULL));

  int v = -1;
  CHECK(!sb_read(p, &v) && v == 'a', "present page: hit %d v %d", sb_hit, v);
  CHECK(!sb_write(p + 7, 'b'), "write to a present page");

  CHECK(sb_read(p + PG + 17, &v), "read of a missing page");
  CHECK(sb_signo == SIGBUS && sb_code == BUS_ADRERR, "signo %d code %d", sb_signo, sb_code);
  CHECK((char *)sb_addr == p + PG + 17, "si_addr %p want %p", sb_addr, (void *)(p + PG + 17));
  CHECK(sb_write(p + 2 * PG + 5, 'c'), "write to a missing page");
  CHECK(sb_code == BUS_ADRERR && (char *)sb_addr == p + 2 * PG + 5, "code %d addr %p", sb_code, sb_addr);
  // No fault-around: each page faults on its own.
  CHECK(sb_read(p + 5 * PG, &v), "page 5");
  CHECK(sb_read(p + 4 * PG, &v), "page 4");

  // The kernel reading or writing a missing registered page: EFAULT.
  int pp[2];
  CHECK_OK(pipe(pp));
  CHECK_ERRNO(write(pp[1], p + 3 * PG, 100), EFAULT);
  CHECK(write(pp[1], "x", 1) == 1, "prime pipe");
  CHECK_ERRNO(read(pp[0], p + 3 * PG, 1), EFAULT);
  // The failed syscalls did not fill the page.
  CHECK(sb_read(p + 3 * PG, &v), "page 3 still missing");

  // MADV_DONTNEED makes a page missing again.
  CHECK_OK(madvise(p, PG, MADV_DONTNEED));
  CHECK(sb_read(p, &v), "page 0 after DONTNEED");

  // Closing the userfaultfd unregisters: missing pages zero-fill again.
  close(fd);
  CHECK(!sb_read(p + PG + 17, &v) && v == 0, "after close: hit %d v %d", sb_hit, v);
  CHECK(!sb_write(p + 2 * PG, 'z'), "write after close");
  CHECK(!sb_read(p, &v) && v == 0, "page 0 after close");
  PARITY_DONE();
}
