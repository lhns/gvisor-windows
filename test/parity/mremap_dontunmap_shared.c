// MREMAP_DONTUNMAP on MAP_SHARED|MAP_ANONYMOUS (what ART's probe maps; ADR
// 0081): the old range keeps mapping the same object.
#include "uffd.h"

int main(void) {
  char *p = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  CHECK(p != MAP_FAILED, "mmap");
  memset(p, 0x31, 2 * PG);
  char *q = mremap(p, 2 * PG, 2 * PG, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, 0);
  CHECK(q != MAP_FAILED && q != p, "mremap: %p (errno %d)", (void *)q, errno);
  if (q == MAP_FAILED) PARITY_DONE();
  CHECK(q[0] == 0x31 && q[2 * PG - 1] == 0x31, "new range sees the data");
  CHECK(p[0] == 0x31 && p[2 * PG - 1] == 0x31, "old range still maps the object");
  q[10] = 0x44;
  CHECK(p[10] == 0x44, "one object: write through the new range is seen by the old");
  p[PG + 10] = 0x45;
  CHECK(q[PG + 10] == 0x45, "and the other way");
  PARITY_DONE();
}
