// A fault past the end of a file mapping raises SIGBUS with si_code
// BUS_ADRERR and the exact address (ADR 0081: the Sentry kept the SIGSEGV
// si_code for every BusError).
#include "uffd.h"

int main(void) {
  sb_install();
  int fd = memfd_create("sigbus", 0);
  CHECK(fd >= 0, "memfd_create");
  CHECK_OK(ftruncate(fd, PG));
  char *p = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  CHECK(p != MAP_FAILED, "mmap");
  if (p == MAP_FAILED) PARITY_DONE();
  int v;
  CHECK(!sb_read(p + 7, &v), "inside the file");
  CHECK(sb_read(p + PG + 123, &v), "read past EOF must SIGBUS");
  CHECK(sb_signo == SIGBUS && sb_code == BUS_ADRERR, "signo %d code %d", sb_signo, sb_code);
  CHECK((char *)sb_addr == p + PG + 123, "si_addr %p want %p", sb_addr, (void *)(p + PG + 123));
  CHECK(sb_write(p + PG + 5, 1), "write past EOF must SIGBUS");
  CHECK(sb_code == BUS_ADRERR && (char *)sb_addr == p + PG + 5, "code %d addr %p", sb_code, sb_addr);
  PARITY_DONE();
}
