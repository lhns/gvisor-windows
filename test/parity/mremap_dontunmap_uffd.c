// MREMAP_DONTUNMAP from a registered range (ADR 0081; Linux 6.6
// mremap_userfaultfd_prep without UFFD_FEATURE_EVENT_REMAP): the old range
// stays registered (and now empty), the new range is not registered.
#include "uffd.h"

int main(void) {
  sb_install();
  int fd = uffd_open();
  char *p = anon(4 * PG);
  p[0] = 'a';
  CHECK_OK(uffd_register(fd, p, 4 * PG, NULL));
  char *q = mremap(p, 4 * PG, 4 * PG, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, 0);
  CHECK(q != MAP_FAILED, "mremap (errno %d)", errno);
  if (q == MAP_FAILED) PARITY_DONE();
  int v;
  CHECK(!sb_read(q, &v) && v == 'a', "the present page moved");
  CHECK(!sb_read(q + PG, &v) && v == 0, "new range is not registered: zero fill (hit %d)", sb_hit);
  // The old range is registered and its page is gone.
  CHECK(sb_read(p, &v), "old range, page 0 must SIGBUS");
  CHECK(sb_read(p + PG, &v), "old range, page 1 must SIGBUS");
  long long n;
  char page[PG];
  memset(page, 7, PG);
  CHECK(uffd_copy(fd, p, page, PG, &n) == 0, "copy into the old range");
  CHECK(!sb_read(p, &v) && v == 7, "filled");
  CHECK_ERRNO(uffd_copy(fd, q + 2 * PG, page, PG, &n), ENOENT);
  PARITY_DONE();
}
