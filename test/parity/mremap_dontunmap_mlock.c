// MREMAP_DONTUNMAP and mlock (ADR 0081; Linux 6.6 move_vma): the new vma
// keeps the lock and the old one loses it. Observed through "Locked:" in
// /proc/self/smaps (the Sentry's status has no VmLck).
#include "uffd.h"

// Sum of Locked (kB) of the vmas inside [lo, hi).
static long locked_kb(const char *lo, const char *hi) {
  FILE *f = fopen("/proc/self/smaps", "r");
  char line[512];
  long sum = 0;
  int in = 0;
  while (f && fgets(line, sizeof(line), f)) {
    unsigned long a, b;
    long kb;
    if (sscanf(line, "%lx-%lx ", &a, &b) == 2) {
      in = (const char *)a >= lo && (const char *)b <= hi;
    } else if (in && sscanf(line, "Locked: %ld kB", &kb) == 1) {
      sum += kb;
    }
  }
  if (f) fclose(f);
  return sum;
}

int main(void) {
  char *p = anon(4 * PG);
  if (mlock(p, 4 * PG) != 0) SKIP("mlock: errno %d", errno);
  CHECK(locked_kb(p, p + 4 * PG) == 16, "locked before: %ld kB", locked_kb(p, p + 4 * PG));
  char *q = mremap(p, 4 * PG, 4 * PG, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, 0);
  CHECK(q != MAP_FAILED, "mremap (errno %d)", errno);
  if (q == MAP_FAILED) PARITY_DONE();
  CHECK(locked_kb(q, q + 4 * PG) == 16, "new range locked: %ld kB", locked_kb(q, q + 4 * PG));
  CHECK(locked_kb(p, p + 4 * PG) == 0, "old range locked: %ld kB", locked_kb(p, p + 4 * PG));
  // Unlocking the old range changes nothing; the new one still holds the lock.
  CHECK_OK(munlock(p, 4 * PG));
  CHECK(locked_kb(q, q + 4 * PG) == 16, "new range after munlock(old): %ld kB", locked_kb(q, q + 4 * PG));
  CHECK_OK(munlock(q, 4 * PG));
  CHECK(locked_kb(q, q + 4 * PG) == 0, "new range after munlock(new): %ld kB", locked_kb(q, q + 4 * PG));
  PARITY_DONE();
}
