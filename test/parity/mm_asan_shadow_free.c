// Nothing is mapped in [0x7fff8000, 0x10007fff8000), where an x86_64 ASAN
// binary (shadow offset 0x7fff8000) places its shadow memory: Android's
// bluetooth HAL is one and aborts "Shadow memory range interleaves with an
// existing memory mapping" otherwise. compiler-rt asan_mapping.h.
#include <stdio.h>
#include <string.h>

#include "parity.h"

int main(void) {
  const unsigned long lo = 0x7fff8000UL, hi = 0x10007fff8000UL;
  FILE *f = fopen("/proc/self/maps", "r");
  CHECK(f != NULL, "open maps");
  if (!f) PARITY_DONE();
  char line[512];
  int n = 0;
  while (fgets(line, sizeof line, f)) {
    unsigned long a, b;
    if (sscanf(line, "%lx-%lx", &a, &b) != 2) continue;
    n++;
    CHECK(b <= lo || a >= hi, "mapping inside the ASAN shadow range: %s", line);
  }
  fclose(f);
  CHECK(n > 0, "no mappings read");
  PARITY_DONE();
}
