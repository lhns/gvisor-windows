// A non-fixed mmap whose hint is free gets exactly the hint, also when the
// range reaches into the low 4 GiB far past the program image: ART's CC heap
// asks for 1 GiB + 256 KiB at 0x6000000 (its compressed references need the low
// 4 GiB) and aborts if it gets anything else. Linux mm/mmap.c
// get_unmapped_area(): a free hint is taken.
#define _GNU_SOURCE
#include <sys/mman.h>
#include <unistd.h>

#include "parity.h"

int main(void) {
  const unsigned long hint = 0x6000000UL, len = 0x40040000UL;
  char *m = mmap((void *)hint, len, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(m != MAP_FAILED, "mmap");
  CHECK((unsigned long)m == hint, "got %p, want %#lx", (void *)m, hint);
  if (m != MAP_FAILED) {
    m[0] = 1;
    m[len - 1] = 2;
    CHECK(m[0] == 1 && m[len - 1] == 2, "readback");
    CHECK_OK(munmap(m, len));
  }
  PARITY_DONE();
}
