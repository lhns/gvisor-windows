// mm_low4g_hint with diagnostics: always prints the result, errno, the maps
// before and after, and which mappings overlap the hinted range.
#define _GNU_SOURCE
#include <sys/mman.h>
#include <unistd.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>

static void dump(const char *tag) {
  printf("--- /proc/self/maps %s\n", tag);
  FILE *f = fopen("/proc/self/maps", "r");
  char l[512];
  while (f && fgets(l, sizeof l, f)) fputs(l, stdout);
  if (f) fclose(f);
}

int main(void) {
  const unsigned long hint = 0x6000000UL, len = 0x40040000UL;
  printf("brk(0)=%p\n", sbrk(0));
  dump("before");
  errno = 0;
  char *m = mmap((void *)hint, len, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  int e = errno;
  printf("mmap(hint=%#lx,len=%#lx) = %p errno=%d (%s) -> %s\n", hint, len,
         (void *)m, e, strerror(e), (unsigned long)m == hint ? "HINT TAKEN" : "HINT NOT TAKEN");
  dump("after");
  if (m != MAP_FAILED) munmap(m, len);
  errno = 0;
  char *n = mmap((void *)hint, len, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  e = errno;
  printf("MAP_FIXED_NOREPLACE same range = %p errno=%d (%s)\n", (void *)n, e, strerror(e));
  if (n != MAP_FAILED) munmap(n, len);
  return (unsigned long)m == hint ? 0 : 1;
}
