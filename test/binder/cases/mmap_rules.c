// binder mmap rules (binder_mmap, binder_alloc_mmap_handler; Rust Process::mmap):
// read-only only, one mapping per open file, only the opening process, and the
// mapping is not inherited by fork (VM_DONTCOPY).
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/android/binder.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

#define MAP_SIZE (128 * 1024)

static char devpath[256];
static sigjmp_buf jb;
static volatile int got_sig;

static void on_sig(int sig) {
  got_sig = sig;
  siglongjmp(jb, 1);
}

static int open_binder(void) {
  int fd = open(devpath, O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    printf("FAIL open %s: %s\n", devpath, strerror(errno));
    exit(1);
  }
  return fd;
}

int main(void) {
  if (unshare(CLONE_NEWNS) < 0) SKIP("unshare(CLONE_NEWNS): %s", strerror(errno));
  CHECK_OK(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));
  char dir[] = "/tmp/bfsXXXXXX";
  if (!mkdtemp(dir)) SKIP("mkdtemp: %s", strerror(errno));
  if (mount("binder", dir, "binder", 0, NULL) < 0) {
    printf("FAIL mount binderfs: %s\n", strerror(errno));
    return 1;
  }
  snprintf(devpath, sizeof(devpath), "%s/binder", dir);

  unsigned char vec[MAP_SIZE / 4096];

  // The mapping must be read-only, shared or private.
  int fd1 = open_binder();
  CHECK_ERRNO(mmap(NULL, MAP_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd1, 0), EPERM);
  CHECK_ERRNO(mmap(NULL, MAP_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd1, 0), EPERM);
  CHECK_ERRNO(mmap(NULL, MAP_SIZE, PROT_WRITE, MAP_SHARED, fd1, 0), EPERM);
  // The failed attempts did not use up the one mapping.
  void *m1 = mmap(NULL, MAP_SIZE, PROT_READ, MAP_SHARED, fd1, 0);
  CHECK(m1 != MAP_FAILED, "PROT_READ MAP_SHARED mmap");

  // It cannot be made writable later (VM_MAYWRITE is cleared).
  if (m1 != MAP_FAILED) {
    CHECK_ERRNO(mprotect(m1, MAP_SIZE, PROT_READ | PROT_WRITE), EACCES);
    CHECK_OK(mprotect(m1, MAP_SIZE, PROT_READ));
    CHECK_OK(mincore(m1, MAP_SIZE, vec));
  }

  // No buffer has been allocated, so no page is there: reading it is SIGBUS.
  if (m1 != MAP_FAILED) {
    struct sigaction sa = {.sa_handler = on_sig};
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);
    if (!sigsetjmp(jb, 1)) {
      volatile char c = *(volatile char *)m1;
      (void)c;
    }
    CHECK(got_sig == SIGBUS, "read of an unallocated page: signal %d, want SIGBUS", got_sig);
  }

  // One mapping per open file, while the first one exists.
  CHECK_ERRNO(mmap(NULL, MAP_SIZE, PROT_READ, MAP_SHARED, fd1, 0), EBUSY);

  // MAP_PRIVATE works on another file; so does a mapping above the 4 MiB cap.
  int fd2 = open_binder();
  void *m2 = mmap(NULL, MAP_SIZE, PROT_READ, MAP_PRIVATE, fd2, 0);
  CHECK(m2 != MAP_FAILED, "PROT_READ MAP_PRIVATE mmap");
  int fd3 = open_binder();
  size_t big = 8 * 1024 * 1024;
  void *m3 = mmap(NULL, big, PROT_READ, MAP_PRIVATE, fd3, 0);
  CHECK(m3 != MAP_FAILED, "8 MiB mmap");

  // fork: the child does not get the mapping, and cannot map an inherited file
  // (only the process that opened it may).
  int fd4 = open_binder();
  pid_t pid = fork();
  if (pid == 0) {
    CHECK_ERRNO(mincore(m1, MAP_SIZE, vec), ENOMEM);
    CHECK_ERRNO(mincore(m2, MAP_SIZE, vec), ENOMEM);
    CHECK_ERRNO(mincore(m3, 4096, vec), ENOMEM);
    CHECK_ERRNO(mmap(NULL, MAP_SIZE, PROT_READ, MAP_SHARED, fd4, 0), EINVAL);
    // The check is for the opener, before the "already mapped" one.
    CHECK_ERRNO(mmap(NULL, MAP_SIZE, PROT_READ, MAP_SHARED, fd1, 0), EINVAL);
    fflush(stdout);
    _exit(parity_failed);
  }
  CHECK(pid > 0, "fork");
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
        "child status %#x", status);
  // The parent still has its mappings, and fd4 can still be mapped here.
  CHECK_OK(mincore(m1, MAP_SIZE, vec));
  CHECK_OK(mincore(m2, MAP_SIZE, vec));
  CHECK(mmap(NULL, MAP_SIZE, PROT_READ, MAP_SHARED, fd4, 0) != MAP_FAILED, "mmap of fd4 in the opener");

  PARITY_DONE();
}
