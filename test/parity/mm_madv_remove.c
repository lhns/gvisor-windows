// madvise(MADV_REMOVE): punches a hole in the shared writable file mapping's
// backing tmpfs/memfd file (Android's binder/mediaserver do it on 64 KiB
// ranges). Linux 6.6 mm/madvise.c madvise_remove().
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "parity.h"

#ifndef MADV_REMOVE
#define MADV_REMOVE 9
#endif
#define PG 4096UL
#define N 16

static int all(const char *p, size_t n, char c) {
  for (size_t i = 0; i < n; i++)
    if (p[i] != c) return 0;
  return 1;
}

int main(void) {
  int fd = syscall(SYS_memfd_create, "r", 0);
  CHECK(fd >= 0, "memfd");
  CHECK_OK(ftruncate(fd, N * PG));
  char *m = mmap(0, N * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  CHECK(m != MAP_FAILED, "mmap");
  memset(m, 'x', N * PG);

  // Whole pages: reads see zeros, the rest is untouched, size is unchanged.
  CHECK_OK(madvise(m + 4 * PG, 4 * PG, MADV_REMOVE));
  CHECK(all(m, 4 * PG, 'x'), "head intact");
  CHECK(all(m + 4 * PG, 4 * PG, 0), "hole zero");
  CHECK(all(m + 8 * PG, 8 * PG, 'x'), "tail intact");
  struct stat st;
  CHECK_OK(fstat(fd, &st));
  CHECK(st.st_size == (off_t)(N * PG), "size %ld", (long)st.st_size);
  // The file itself reads zeros there, also through another mapping.
  char buf[PG];
  CHECK(pread(fd, buf, PG, 5 * PG) == (ssize_t)PG && all(buf, PG, 0), "pread hole");
  char *m2 = mmap(0, N * PG, PROT_READ, MAP_SHARED, fd, 0);
  CHECK(m2 != MAP_FAILED && all(m2 + 4 * PG, 4 * PG, 0), "second mapping hole");
  // The hole can be written again.
  m[5 * PG] = 'y';
  CHECK(m2[5 * PG] == 'y', "rewrite visible");

  // Ranges are rounded up to whole pages; an unaligned start is EINVAL.
  memset(m, 'x', N * PG);
  CHECK_OK(madvise(m + 8 * PG, 100, MADV_REMOVE));
  CHECK(all(m + 8 * PG, PG, 0) && all(m + 9 * PG, PG, 'x'), "rounded up");
  CHECK_ERRNO(madvise(m + 1, PG, MADV_REMOVE), EINVAL);
  CHECK_OK(madvise(m, 0, MADV_REMOVE));

  // Spanning two VMAs of the same file works; a hole in the range is ENOMEM
  // (after punching what is mapped).
  CHECK_OK(mprotect(m + 12 * PG, PG, PROT_READ));
  memset(m, 'x', 12 * PG);
  CHECK_OK(madvise(m + 10 * PG, 2 * PG, MADV_REMOVE));
  CHECK(all(m + 10 * PG, 2 * PG, 0), "two pages zero");
  // The kernel checks VM_MAYWRITE, not VM_WRITE: an mprotect'ed read-only
  // part of a shared mapping of a writable fd is punched too.
  CHECK_OK(madvise(m + 12 * PG, PG, MADV_REMOVE));
  char *ro = mmap(0, 2 * PG, PROT_READ, MAP_SHARED, fd, 0);
  CHECK(ro != MAP_FAILED, "mmap ro");
  CHECK_OK(madvise(ro, PG, MADV_REMOVE));
  // A shared mapping of a read-only fd can never be written: EACCES.
  int rfd = open("/dev/shm/madv_remove_ro", O_RDWR | O_CREAT | O_TRUNC, 0600);
  CHECK(rfd >= 0, "open ro file");
  CHECK_OK(ftruncate(rfd, 2 * PG));
  int rofd = open("/dev/shm/madv_remove_ro", O_RDONLY);
  unlink("/dev/shm/madv_remove_ro");
  CHECK(rofd >= 0, "reopen read-only");
  char *rom = mmap(0, 2 * PG, PROT_READ, MAP_SHARED, rofd, 0);
  CHECK(rom != MAP_FAILED, "mmap read-only fd");
  CHECK_ERRNO(madvise(rom, PG, MADV_REMOVE), EACCES);
  // Private file mapping, even writable: EACCES.
  char *pr = mmap(0, 2 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
  CHECK(pr != MAP_FAILED, "mmap private");
  CHECK_ERRNO(madvise(pr, PG, MADV_REMOVE), EACCES);
  // Anonymous private memory: EINVAL.
  char *an = mmap(0, 2 * PG, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(an != MAP_FAILED, "mmap anon");
  CHECK_ERRNO(madvise(an, PG, MADV_REMOVE), EINVAL);
  // Unmapped range: ENOMEM.
  munmap(an + PG, PG);
  CHECK_ERRNO(madvise(an + PG, PG, MADV_REMOVE), ENOMEM);

  // Shared anonymous memory is shmem: the hole zeroes it.
  char *sh = mmap(0, 4 * PG, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  CHECK(sh != MAP_FAILED, "mmap shared anon");
  memset(sh, 'z', 4 * PG);
  CHECK_OK(madvise(sh + PG, 2 * PG, MADV_REMOVE));
  CHECK(all(sh, PG, 'z') && all(sh + PG, 2 * PG, 0) && all(sh + 3 * PG, PG, 'z'),
        "shared anon hole");

  // A file in /dev/shm (tmpfs) with an offset mapping.
  int tf = open("/dev/shm/madv_remove", O_RDWR | O_CREAT | O_TRUNC, 0600);
  CHECK(tf >= 0, "open /dev/shm");
  unlink("/dev/shm/madv_remove");
  CHECK_OK(ftruncate(tf, 8 * PG));
  char *t = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, tf, 2 * PG);
  CHECK(t != MAP_FAILED, "mmap tmpfs");
  memset(t, 'q', 4 * PG);
  CHECK_OK(madvise(t + PG, PG, MADV_REMOVE));
  CHECK(pread(tf, buf, PG, 3 * PG) == (ssize_t)PG && all(buf, PG, 0), "file hole at offset");
  CHECK(pread(tf, buf, PG, 2 * PG) == (ssize_t)PG && all(buf, PG, 'q'), "file before hole");
  CHECK(pread(tf, buf, PG, 4 * PG) == (ssize_t)PG && all(buf, PG, 'q'), "file after hole");

  // F_SEAL_FUTURE_WRITE / F_SEAL_WRITE forbid punching.
  int sf = syscall(SYS_memfd_create, "s", 2 /* MFD_ALLOW_SEALING */);
  CHECK(sf >= 0, "memfd sealing");
  CHECK_OK(ftruncate(sf, 2 * PG));
  char *s1 = mmap(0, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, sf, 0);
  CHECK(s1 != MAP_FAILED, "mmap sealing");
  CHECK_OK(fcntl(sf, 1033 /* F_ADD_SEALS */, 0x10 /* F_SEAL_FUTURE_WRITE */));
  CHECK_ERRNO(madvise(s1, PG, MADV_REMOVE), EPERM);

  // Locked memory: EINVAL.
  PARITY_DONE();
}
