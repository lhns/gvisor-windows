// memfd_create MFD_EXEC / MFD_NOEXEC_SEAL and the F_SEAL_EXEC /
// F_SEAL_FUTURE_WRITE seals (Android 15 libcutils uses them).
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "parity.h"

#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#define F_GET_SEALS 1034
#endif
#define MFD_ALLOW_SEALING 0x2
#define MFD_NOEXEC_SEAL 0x8
#define MFD_EXEC 0x10
#define SEAL_SEAL 0x1
#define SEAL_FUTURE_WRITE 0x10
#define SEAL_EXEC 0x20

static int memfd(unsigned flags) { return syscall(SYS_memfd_create, "t", flags); }

static mode_t modeof(int fd) {
  struct stat st;
  fstat(fd, &st);
  return st.st_mode & 07777;
}

int main(void) {
  int fd;

  // Flag validation.
  CHECK_ERRNO(memfd(MFD_EXEC | MFD_NOEXEC_SEAL), EINVAL);
  CHECK_ERRNO(memfd(0x8000), EINVAL);
  fd = memfd(MFD_EXEC);
  CHECK(fd >= 0, "MFD_EXEC");
  CHECK(modeof(fd) == 0777, "MFD_EXEC mode %o", modeof(fd));
  CHECK(fcntl(fd, F_GET_SEALS) == SEAL_SEAL, "MFD_EXEC seals %#x",
        fcntl(fd, F_GET_SEALS));
  close(fd);
  fd = memfd(MFD_EXEC | MFD_ALLOW_SEALING);
  CHECK(fd >= 0 && fcntl(fd, F_GET_SEALS) == 0, "EXEC|ALLOW_SEALING");
  close(fd);

  // MFD_NOEXEC_SEAL implies sealing, no exec bits and F_SEAL_EXEC.
  fd = memfd(MFD_NOEXEC_SEAL);
  CHECK(fd >= 0, "MFD_NOEXEC_SEAL");
  CHECK(modeof(fd) == 0666, "NOEXEC_SEAL mode %o", modeof(fd));
  CHECK(fcntl(fd, F_GET_SEALS) == SEAL_EXEC, "NOEXEC_SEAL seals %#x",
        fcntl(fd, F_GET_SEALS));
  CHECK_ERRNO(fchmod(fd, 0777), EPERM);
  CHECK_ERRNO(fchmod(fd, 0766), EPERM);
  CHECK_OK(fchmod(fd, 0600));  // exec bits unchanged
  CHECK_OK(fcntl(fd, F_ADD_SEALS, SEAL_SEAL));
  CHECK(fcntl(fd, F_GET_SEALS) == (SEAL_EXEC | SEAL_SEAL), "seals after SEAL");
  CHECK_ERRNO(fcntl(fd, F_ADD_SEALS, 0x4), EPERM);
  close(fd);
  fd = memfd(MFD_NOEXEC_SEAL | MFD_ALLOW_SEALING);
  CHECK(fd >= 0 && fcntl(fd, F_GET_SEALS) == SEAL_EXEC, "NOEXEC|ALLOW");
  close(fd);

  // Unknown seal bits.
  fd = memfd(MFD_ALLOW_SEALING);
  CHECK_ERRNO(fcntl(fd, F_ADD_SEALS, 0x40), EINVAL);

  // F_SEAL_FUTURE_WRITE.
  CHECK_OK(ftruncate(fd, 4096));
  char *w = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  CHECK(w != MAP_FAILED, "initial writable mapping");
  CHECK_OK(fcntl(fd, F_ADD_SEALS, SEAL_FUTURE_WRITE));  // ok with mappings
  CHECK(fcntl(fd, F_GET_SEALS) == SEAL_FUTURE_WRITE, "seals %#x",
        fcntl(fd, F_GET_SEALS));
  if (w != MAP_FAILED) {
    w[0] = 5;  // the existing mapping keeps working
    char c = 0;
    CHECK(pread(fd, &c, 1, 0) == 1 && c == 5, "read back %d", c);
  }
  CHECK_ERRNO(write(fd, "x", 1), EPERM);
  CHECK_ERRNO(pwrite(fd, "x", 1, 0), EPERM);
  errno = 0;
  void *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  CHECK(m == MAP_FAILED && errno == EPERM, "new shared writable: %p errno %d", m,
        errno);
  m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
  CHECK(m != MAP_FAILED, "private writable");
  m = mmap(0, 4096, PROT_READ, MAP_SHARED, fd, 0);
  CHECK(m != MAP_FAILED, "shared read-only");
  if (m != MAP_FAILED) CHECK_ERRNO(mprotect(m, 4096, PROT_READ | PROT_WRITE), EACCES);
  CHECK_OK(ftruncate(fd, 8192));  // growing is not sealed
  PARITY_DONE();
}
