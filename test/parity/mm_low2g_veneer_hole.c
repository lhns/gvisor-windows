// The guest can map [0x3FC00000, 0x42000000) when nothing of its own is there:
// ART places its non-moving and zygote spaces around 0x40000000 and aborts if
// the kernel refuses. The Windows engine used to keep its %fs veneer areas
// in that range (ADR 0085). Linux: a free MAP_FIXED_NOREPLACE range is taken.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "parity.h"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

int main(void) {
  const unsigned long lo = 0x3FC00000UL, len = 0x2400000UL, hi = lo + len;
  FILE *f = fopen("/proc/self/maps", "r");
  CHECK(f != NULL, "open maps");
  if (!f) PARITY_DONE();
  char line[512];
  while (fgets(line, sizeof line, f)) {
    unsigned long a, b;
    // Only the program's own brk heap may be there (Linux randomises brk up to
    // ~1 GiB above the image): skip then. Anything else, such as an engine's
    // reserved hole, is what the case is about.
    if (sscanf(line, "%lx-%lx", &a, &b) == 2 && a < hi && b > lo && strstr(line, "[heap]")) {
      fclose(f);
      SKIP("the brk heap %lx-%lx intersects the range", a, b);
    }
  }
  fclose(f);
  char *m = mmap((void *)lo, len, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  CHECK(m != MAP_FAILED, "mmap");
  CHECK((unsigned long)m == lo, "got %p, want %#lx", (void *)m, lo);
  if (m != MAP_FAILED) {
    m[0] = 1;
    m[len - 1] = 2;
    CHECK(m[0] == 1 && m[len - 1] == 2, "readback");
    CHECK_OK(munmap(m, len));
  }
  PARITY_DONE();
}
