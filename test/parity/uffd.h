// Helpers for the userfaultfd / MREMAP_DONTUNMAP parity cases (ADR 0081).
#ifndef UFFD_H
#define UFFD_H

#define _GNU_SOURCE
#include "parity.h"
#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <poll.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef UFFD_USER_MODE_ONLY
#define UFFD_USER_MODE_ONLY 1
#endif
#ifndef MREMAP_DONTUNMAP
#define MREMAP_DONTUNMAP 4
#endif
#ifndef BUS_ADRERR
#define BUS_ADRERR 2
#endif

#define PG 4096UL

static long uffd_new(int flags) { return syscall(SYS_userfaultfd, flags); }

// uffd_open: a SIGBUS-mode context (O_CLOEXEC|O_NONBLOCK|USER_MODE_ONLY) with
// the API handshake done. Skips the case if the kernel has no userfaultfd.
static int uffd_open(void) {
  long fd = uffd_new(O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY);
  if (fd < 0) {
    printf("FAIL userfaultfd: errno %d (%s)\n", errno, strerror(errno));
    exit(1);
  }
  struct uffdio_api api = {.api = UFFD_API, .features = UFFD_FEATURE_SIGBUS};
  if (ioctl(fd, UFFDIO_API, &api) != 0) {
    printf("FAIL UFFDIO_API(SIGBUS): errno %d (%s)\n", errno, strerror(errno));
    exit(1);
  }
  return (int)fd;
}

static int uffd_register(int fd, void *addr, size_t len, uint64_t *ioctls) {
  struct uffdio_register r = {.range = {(uintptr_t)addr, len},
                              .mode = UFFDIO_REGISTER_MODE_MISSING};
  int rc = ioctl(fd, UFFDIO_REGISTER, &r);
  if (rc == 0 && ioctls) *ioctls = r.ioctls;
  return rc;
}

static int uffd_unregister(int fd, void *addr, size_t len) {
  struct uffdio_range r = {(uintptr_t)addr, len};
  return ioctl(fd, UFFDIO_UNREGISTER, &r);
}

static int uffd_copy(int fd, void *dst, const void *src, size_t len, long long *copied) {
  struct uffdio_copy c = {.dst = (uintptr_t)dst, .src = (uintptr_t)src, .len = len, .mode = 0, .copy = 0x7777};
  int rc = ioctl(fd, UFFDIO_COPY, &c);
  if (copied) *copied = c.copy;
  return rc;
}

static int uffd_zero(int fd, void *dst, size_t len, long long *done) {
  struct uffdio_zeropage z = {.range = {(uintptr_t)dst, len}, .mode = 0, .zeropage = 0x7777};
  int rc = ioctl(fd, UFFDIO_ZEROPAGE, &z);
  if (done) *done = z.zeropage;
  return rc;
}

static void *anon(size_t len) {
  void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) {
    printf("FAIL mmap(%zu): errno %d (%s)\n", len, errno, strerror(errno));
    exit(1);
  }
  return p;
}

// SIGBUS capture: sb_read/sb_write return 1 if the access raised SIGBUS, and
// then sb_code/sb_addr hold si_code and si_addr.
static sigjmp_buf sb_env;
static volatile int sb_hit, sb_code, sb_signo;
static volatile void *sb_addr;
static void sb_handler(int sig, siginfo_t *si, void *uc) {
  (void)uc;
  sb_hit = 1;
  sb_signo = sig;
  sb_code = si->si_code;
  sb_addr = si->si_addr;
  siglongjmp(sb_env, 1);
}
static void sb_install(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = sb_handler;
  sa.sa_flags = SA_SIGINFO | SA_NODEFER;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGBUS, &sa, NULL);
}
static int sb_read(volatile char *p, int *val) {
  sb_hit = 0;
  if (sigsetjmp(sb_env, 1) == 0) {
    volatile char c = *p;
    if (val) *val = (unsigned char)c;
  }
  return sb_hit;
}
static int sb_write(volatile char *p, char v) {
  sb_hit = 0;
  if (sigsetjmp(sb_env, 1) == 0) *p = v;
  return sb_hit;
}

#endif
