// prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME): the way bionic's linker and ART
// name their mappings (anonymous private pages, the anonymous .bss tail of an
// ELF, names of 79..81 characters). Linux 6.6 mm/madvise.c
// madvise_vma_anon_name(), kernel/sys.c prctl_set_vma().
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "parity.h"

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#define PR_SET_VMA_ANON_NAME 0
#endif

#define PG 4096UL

// Zero-filled tail of this static binary: whole pages of it are anonymous.
static char bss[1 << 20] __attribute__((aligned(4096)));

static int setname(void *addr, size_t len, const char *name) {
  return prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long)addr, len,
               (unsigned long)name);
}

// Reports whether /proc/self/maps has a line for addr ending in want.
static int maps_has(void *addr, const char *want) {
  FILE *f = fopen("/proc/self/maps", "r");
  char line[512];
  int found = 0;
  if (!f) return 0;
  while (fgets(line, sizeof line, f)) {
    unsigned long lo, hi;
    if (sscanf(line, "%lx-%lx", &lo, &hi) != 2) continue;
    if ((unsigned long)addr >= lo && (unsigned long)addr < hi) {
      size_t n = strlen(line);
      while (n && (line[n - 1] == '\n')) line[--n] = 0;
      size_t w = strlen(want);
      found = n >= w && strcmp(line + n - w, want) == 0;
      if (!found) printf("maps line: %s\n", line);
      break;
    }
  }
  fclose(f);
  return found;
}

int main(void) {
  // Anonymous private mapping, as bionic's allocator makes them.
  char *p = mmap(0, 8 * PG, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(p != MAP_FAILED, "mmap");
  CHECK_OK(setname(p, 8 * PG, "linker_alloc"));
  CHECK(maps_has(p, "[anon:linker_alloc]"), "maps name");
  // Sub-page and unaligned lengths round up to pages.
  CHECK_OK(setname(p, 0x450, "small"));
  CHECK(maps_has(p, "[anon:small]"), "maps name small");
  CHECK(maps_has(p + PG, "[anon:linker_alloc]"), "rest keeps name");
  // Clearing with a NULL name.
  CHECK_OK(setname(p, PG, NULL));
  CHECK(!maps_has(p, "[anon:small]"), "cleared");
  // Nested split inside the mapping.
  CHECK_OK(setname(p + 2 * PG, 3 * PG, "mid"));
  CHECK(maps_has(p + 3 * PG, "[anon:mid]"), "mid");
  CHECK(maps_has(p + 6 * PG, "[anon:linker_alloc]"), "tail");

  // Name lengths: 79 characters (plus NUL, 80 bytes) fit, 80 and 81 do not.
  char name[128];
  memset(name, 'a', sizeof name);
  name[79] = 0;
  CHECK_OK(setname(p, PG, name));
  name[79] = 'a';
  name[80] = 0;
  CHECK_ERRNO(setname(p, PG, name), EINVAL);
  name[80] = 'a';
  name[81] = 0;
  CHECK_ERRNO(setname(p, PG, name), EINVAL);

  // Invalid characters.
  CHECK_ERRNO(setname(p, PG, "a[b"), EINVAL);
  CHECK_ERRNO(setname(p, PG, "a$b"), EINVAL);
  CHECK_ERRNO(setname(p, PG, "a\\b"), EINVAL);
  CHECK_ERRNO(setname(p, PG, "a\nb"), EINVAL);
  CHECK_OK(setname(p, PG, "dalvik-main space (region space)"));

  // A name that ends exactly at the end of its page, next page inaccessible.
  char *q = mmap(0, 2 * PG, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(q != MAP_FAILED, "mmap q");
  CHECK_OK(mprotect(q + PG, PG, PROT_NONE));
  strcpy(q + PG - 8, "edge123");  // 7 chars + NUL fill the last 8 bytes
  CHECK_OK(setname(p, PG, q + PG - 8));
  // Unterminated name running into the inaccessible page.
  memset(q + PG - 8, 'x', 8);
  CHECK_ERRNO(setname(p, PG, q + PG - 8), EFAULT);
  CHECK_ERRNO(setname(p, PG, (void *)8), EFAULT);

  // Argument checks.
  CHECK_ERRNO(setname(p + 1, PG, "x"), EINVAL);
  CHECK_ERRNO(prctl(PR_SET_VMA, 1, (unsigned long)p, PG, (unsigned long)"x"), EINVAL);
  char *g = mmap(0, 3 * PG, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(g != MAP_FAILED, "mmap g");
  CHECK_OK(munmap(g + PG, PG));
  CHECK_ERRNO(setname(g, 3 * PG, "x"), ENOMEM);
  CHECK_OK(setname(p, 0, "x"));

  // The anonymous tail of this binary's .bss (what bionic names).
  char *b = (char *)(((uintptr_t)bss + PG - 1) & ~(PG - 1)) + PG;
  CHECK_OK(setname(b, 16 * PG, "bss"));
  CHECK(maps_has(b, "[anon:bss]"), "bss maps name");

  // Shared anonymous memory is nameable, with the anon_shmem name.
  char *s = mmap(0, 2 * PG, PROT_READ | PROT_WRITE,
                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  CHECK(s != MAP_FAILED, "mmap shared");
  CHECK_OK(setname(s, 2 * PG, "ashmem"));
  CHECK(maps_has(s, "[anon_shmem:ashmem]"), "shmem name");

  // File-backed mappings are not: EBADF.
  int fd = syscall(SYS_memfd_create, "m", 0);
  CHECK(fd >= 0, "memfd");
  CHECK_OK(ftruncate(fd, 2 * PG));
  char *m = mmap(0, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  CHECK(m != MAP_FAILED, "mmap memfd");
  // memfd/tmpfs mappings are named like anonymous shared memory.
  CHECK_OK(setname(m, 2 * PG, "x"));
  char *mp = mmap(0, 2 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
  CHECK(mp != MAP_FAILED, "mmap memfd private");
  CHECK_OK(setname(mp, 2 * PG, "x"));
  char *e = mmap(0, PG, PROT_READ, MAP_PRIVATE, open("/proc/self/exe", O_RDONLY), 0);
  CHECK(e != MAP_FAILED, "mmap exe");
  CHECK_ERRNO(setname(e, PG, "x"), EBADF);
  // /dev/zero private keeps its vm_file: not nameable.
  int z = open("/dev/zero", O_RDWR);
  char *zp = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, z, 0);
  CHECK(zp != MAP_FAILED, "mmap /dev/zero");
  CHECK_ERRNO(setname(zp, PG, "zero"), EBADF);

  // A mapping that is mremap'ed keeps being nameable.
  char *r0 = mmap(0, 8 * PG, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(r0 != MAP_FAILED, "mmap r0");
  CHECK_OK(setname(r0, 8 * PG, "before"));
  char *r = mremap(r0, 8 * PG, 16 * PG, MREMAP_MAYMOVE);
  CHECK(r != MAP_FAILED, "mremap");
  CHECK_OK(setname(r, 16 * PG, "grown"));

  PARITY_DONE();
}
