// MREMAP_DONTUNMAP argument rules (ADR 0081; Linux 6.6 mm/mremap.c).
#include "uffd.h"

#define DU (MREMAP_MAYMOVE | MREMAP_DONTUNMAP)

int main(void) {
  char *p = anon(4 * PG);
  char *d = anon(4 * PG);
  // Needs MAYMOVE.
  CHECK_ERRNO(mremap(p, 4 * PG, 4 * PG, MREMAP_DONTUNMAP, 0), EINVAL);
  // FIXED without MAYMOVE.
  CHECK_ERRNO(mremap(p, 4 * PG, 4 * PG, MREMAP_DONTUNMAP | MREMAP_FIXED, d), EINVAL);
  // No resizing.
  CHECK_ERRNO(mremap(p, 4 * PG, 8 * PG, DU, 0), EINVAL);
  CHECK_ERRNO(mremap(p, 4 * PG, 2 * PG, DU, 0), EINVAL);
  CHECK_ERRNO(mremap(p, 0, 4 * PG, DU, 0), EINVAL);
  CHECK_ERRNO(mremap(p, 0, 0, DU, 0), EINVAL);
  // Old address unaligned, unmapped.
  CHECK_ERRNO(mremap(p + 1, 4 * PG, 4 * PG, DU, 0), EINVAL);
  char *hole = anon(PG);
  munmap(hole, PG);
  CHECK_ERRNO(mremap(hole, PG, PG, DU, 0), EFAULT);
  // New address: unaligned, overlapping the old range.
  CHECK_ERRNO(mremap(p, 4 * PG, 4 * PG, DU | MREMAP_FIXED, d + 1), EINVAL);
  CHECK_ERRNO(mremap(p, 4 * PG, 4 * PG, DU | MREMAP_FIXED, p + PG), EINVAL);
  CHECK_ERRNO(mremap(p, 4 * PG, 4 * PG, DU | MREMAP_FIXED, p), EINVAL);
  // Unknown flag.
  CHECK_ERRNO(mremap(p, 4 * PG, 4 * PG, DU | 8, 0), EINVAL);
  PARITY_DONE();
}
