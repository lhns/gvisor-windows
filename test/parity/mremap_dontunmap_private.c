// MREMAP_DONTUNMAP on private anonymous memory (ADR 0081; Linux 6.6
// mm/mremap.c): the pages move, the old range stays mapped and reads zero.
#include "uffd.h"

static void fill(char *p, int pages, int seed) {
  for (int i = 0; i < pages; i++) memset(p + i * PG, seed + i, PG);
}
static int same(const char *p, int pages, int seed) {
  for (int i = 0; i < pages; i++)
    for (size_t j = 0; j < PG; j += 511)
      if (p[i * PG + j] != (char)(seed + i)) return 0;
  return 1;
}
static int zero(const char *p, int pages) {
  for (size_t j = 0; j < pages * PG; j += 509)
    if (p[j]) return 0;
  return 1;
}

int main(void) {
  // Without MREMAP_FIXED.
  char *p = anon(4 * PG);
  fill(p, 4, 10);
  char *q = mremap(p, 4 * PG, 4 * PG, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, 0);
  CHECK(q != MAP_FAILED && q != p, "mremap: %p (errno %d)", (void *)q, errno);
  if (q != MAP_FAILED) {
    CHECK(same(q, 4, 10), "data moved");
    CHECK(zero(p, 4), "old range is empty");
    p[3] = 9;  // the old range is a usable mapping
    CHECK(q[3] == 10, "independent copies");
    q[PG] = 'n';
    CHECK(p[PG] == 0, "independent copies (2)");
  }

  // With MREMAP_FIXED over an existing mapping.
  char *a = anon(4 * PG), *d = anon(4 * PG);
  fill(a, 4, 40);
  memset(d, 0xee, 4 * PG);
  char *r = mremap(a, 4 * PG, 4 * PG, MREMAP_MAYMOVE | MREMAP_DONTUNMAP | MREMAP_FIXED, d);
  CHECK(r == d, "fixed mremap: %p (errno %d)", (void *)r, errno);
  CHECK(same(d, 4, 40), "data moved to the fixed address");
  CHECK(zero(a, 4), "old range empty");

  // Part of a mapping: two middle pages of four.
  char *m = anon(4 * PG);
  fill(m, 4, 70);
  char *s = mremap(m + PG, 2 * PG, 2 * PG, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, 0);
  CHECK(s != MAP_FAILED, "partial mremap (errno %d)", errno);
  if (s != MAP_FAILED) {
    CHECK(same(s, 2, 71), "partial: moved");
    CHECK(zero(m + PG, 2), "partial: old middle empty");
    CHECK(same(m, 1, 70) && same(m + 3 * PG, 1, 73), "partial: ends intact");
  }
  PARITY_DONE();
}
