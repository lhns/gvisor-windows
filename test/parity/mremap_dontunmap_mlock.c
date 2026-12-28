// MREMAP_DONTUNMAP and mlock (ADR 0081; Linux 6.6 move_vma): the new vma
// keeps the lock, the old one loses it, and the locked total stays.
#include "uffd.h"

static long vmlck(void) {
  FILE *f = fopen("/proc/self/status", "r");
  char line[256];
  long kb = -1;
  while (f && fgets(line, sizeof(line), f))
    if (sscanf(line, "VmLck: %ld kB", &kb) == 1) break;
  if (f) fclose(f);
  return kb;
}

int main(void) {
  long base = vmlck();
  char *p = anon(4 * PG);
  if (mlock(p, 4 * PG) != 0) SKIP("mlock: errno %d", errno);
  long locked = vmlck();
  CHECK(locked == base + 16, "VmLck %ld -> %ld", base, locked);
  char *q = mremap(p, 4 * PG, 4 * PG, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, 0);
  CHECK(q != MAP_FAILED, "mremap (errno %d)", errno);
  CHECK(vmlck() == locked, "VmLck after mremap: %ld want %ld", vmlck(), locked);
  // Unlocking the old range changes nothing; the new one holds the lock.
  CHECK_OK(munlock(p, 4 * PG));
  CHECK(vmlck() == locked, "VmLck after munlock of the old range: %ld want %ld", vmlck(), locked);
  CHECK_OK(munlock(q, 4 * PG));
  CHECK(vmlck() == base, "VmLck after munlock of the new range: %ld want %ld", vmlck(), base);
  PARITY_DONE();
}
