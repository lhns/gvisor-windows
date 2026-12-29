// MAP_32BIT keeps working with room: ART and 32-bit-pointer runtimes take
// their heaps from the low 2 GiB. Guards the layout change of ADR 0085 (the
// engine's own areas must not eat the low range). Linux: chunks come from
// [0x40000000, 0x80000000) until it is full; at least 900 MiB must be there.
#define _GNU_SOURCE
#include <sys/mman.h>
#include <unistd.h>

#include "parity.h"

#ifndef MAP_32BIT
#define MAP_32BIT 0x40
#endif

int main(void) {
  enum { max = 64 };
  const unsigned long chunk = 64UL << 20;
  void *p[max];
  int n = 0;
  while (n < max) {
    void *m = mmap(NULL, chunk, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (m == MAP_FAILED) {
      CHECK(errno == ENOMEM, "ended with an unexpected errno");
      break;
    }
    CHECK((unsigned long)m + chunk <= 0x80000000UL, "chunk %p not below 2 GiB", m);
    p[n++] = m;
  }
  CHECK((unsigned long)n * chunk >= (900UL << 20), "only %d MiB of MAP_32BIT",
        (int)((unsigned long)n * chunk >> 20));
  for (int i = 0; i < n; i++) CHECK_OK(munmap(p[i], chunk));
  PARITY_DONE();
}
