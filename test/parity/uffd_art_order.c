// The order ART's CMC GC uses (art/runtime/gc/collector/mark_compact.cc):
// mmap, MADV_NOHUGEPAGE, create the uffd, touch the page at X, register
// [base, base+X), then a read below X must SIGBUS; register a subrange,
// unregister it, and mremap(DONTUNMAP|FIXED) the whole range (ADR 0081).
#include "uffd.h"

#define MB (1UL << 20)

int main(void) {
  sb_install();
  char *raw = anon(8 * MB);
  char *base = (char *)(((uintptr_t)raw + 2 * MB - 1) & ~(2 * MB - 1));
  CHECK_OK(madvise(base, 4 * MB, MADV_NOHUGEPAGE));
  int fd = uffd_open();
  size_t x = 3 * MB + 5 * PG;  // not 2 MiB aligned
  base[x] = 1;
  CHECK_OK(uffd_register(fd, base, x, NULL));

  int v;
  CHECK(sb_read(base + x - PG, &v), "page X-1 must SIGBUS");
  CHECK((char *)sb_addr == base + x - PG && sb_code == BUS_ADRERR, "addr %p code %d", sb_addr, sb_code);
  CHECK(sb_read(base, &v), "page 0 must SIGBUS");
  CHECK(sb_read(base + 2 * MB + 3 * PG, &v), "a page in the middle");
  CHECK(!sb_read(base + x, &v) && v == 1, "page X is present and not registered");
  // Beyond the registered part nothing changed: zero-fill, no SIGBUS.
  CHECK(!sb_read(base + x + PG, &v) && v == 0, "page X+1: hit %d v %d", sb_hit, v);

  long long n;
  char page[PG];
  memset(page, 0x5a, PG);
  CHECK(uffd_copy(fd, base + x - PG, page, PG, &n) == 0, "copy to X-1");
  CHECK(!sb_read(base + x - PG + 9, &v) && v == 0x5a, "X-1 filled");
  // Filling X-1 did not fill its neighbours.
  CHECK(sb_read(base + x - 2 * PG, &v), "X-2 still missing");
  CHECK_OK(uffd_unregister(fd, base, x));
  CHECK(!sb_read(base + x - 2 * PG, &v) && v == 0, "X-2 after unregister");

  // The GC registers pieces of a mapping and later moves the whole mapping:
  // unregistering must let the vmas merge back.
  char *m = anon(4 * MB);
  char *t = anon(4 * MB);
  CHECK_OK(madvise(m, 4 * MB, MADV_NOHUGEPAGE));
  m[MB + 3 * PG] = 'm';
  CHECK_OK(uffd_register(fd, m + MB, MB, NULL));
  CHECK_OK(uffd_unregister(fd, m + MB, MB));
  void *r = mremap(m, 4 * MB, 4 * MB, MREMAP_MAYMOVE | MREMAP_DONTUNMAP | MREMAP_FIXED, t);
  CHECK(r == t, "mremap returned %p want %p (errno %d)", r, (void *)t, errno);
  CHECK(t[MB + 3 * PG] == 'm', "data moved");
  CHECK(m[MB + 3 * PG] == 0, "old range is empty");
  PARITY_DONE();
}
