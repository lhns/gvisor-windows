// MADV_NOHUGEPAGE (ADR 0081): touching one page of such a mapping makes only
// that page resident, so ART's registration of [base, base+X) sees the pages
// below X as missing. Observed through Rss in /proc/self/smaps (mincore is
// not usable: the Sentry reports every mapped page resident).
#include "uffd.h"

#define MB (1UL << 20)

// Sum of Rss (kB) of the vmas inside [lo, hi).
static long rss_kb(const char *lo, const char *hi) {
  FILE *f = fopen("/proc/self/smaps", "r");
  char line[512];
  long sum = 0;
  int in = 0;
  while (f && fgets(line, sizeof(line), f)) {
    unsigned long a, b;
    long kb;
    if (sscanf(line, "%lx-%lx ", &a, &b) == 2) {
      in = (const char *)a >= lo && (const char *)b <= hi;
    } else if (in && sscanf(line, "Rss: %ld kB", &kb) == 1) {
      sum += kb;
    }
  }
  if (f) fclose(f);
  return sum;
}

int main(void) {
  char *raw = anon(8 * MB);
  char *base = (char *)(((uintptr_t)raw + 2 * MB - 1) & ~(2 * MB - 1));
  CHECK_OK(madvise(base, 4 * MB, MADV_NOHUGEPAGE));
  base[3 * MB + 5 * PG] = 1;
  long r = rss_kb(base, base + 4 * MB);
  CHECK(r == 4, "Rss after one touch: %ld kB, want 4", r);
  // The flag survives a move of the mapping.
  char *m = mremap(base, 4 * MB, 4 * MB, MREMAP_MAYMOVE);
  CHECK(m != MAP_FAILED, "mremap");
  if (m != MAP_FAILED) {
    m[PG * 9] = 2;
    r = rss_kb(m, m + 4 * MB);
    CHECK(r == 8, "Rss after the move and a second touch: %ld kB, want 8", r);
  }
  PARITY_DONE();
}
