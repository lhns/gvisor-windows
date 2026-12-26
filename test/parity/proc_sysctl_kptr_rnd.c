// /proc/sys/kernel/kptr_restrict and /proc/sys/vm/mmap_rnd_{,compat_}bits:
// Android init writes them at boot and LOG(FATAL)s when they are missing.
// Linux: kptr_restrict 0644, 0..2, writing needs CAP_SYS_ADMIN (EPERM);
// mmap_rnd_bits 0600, x86_64 range 28..32 (compat 8..16), EINVAL outside.
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/capability.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

static int is_gvisor(void) {
  struct utsname u;
  uname(&u);
  return strstr(u.release, "gvisor") != NULL;
}

// rd returns the integer in path, or -1000 with errno set.
static int rd(const char* path) {
  char b[64];
  int fd = open(path, O_RDONLY);
  if (fd < 0) return -1000;
  ssize_t n = read(fd, b, sizeof(b) - 1);
  int e = errno;
  close(fd);
  errno = e;
  if (n <= 0) return -1000;
  b[n] = 0;
  char* end;
  long v = strtol(b, &end, 10);
  if (strcmp(end, "\n") != 0) {
    printf("FAIL: %s read %zd bytes %s: not \"N\\n\"\n", path, n, b);
    parity_failed = 1;
  }
  return (int)v;
}

// wr writes s to path; returns 0 or -errno.
static int wr(const char* path, const char* s) {
  int fd = open(path, O_WRONLY);
  if (fd < 0) return -errno;
  ssize_t n = write(fd, s, strlen(s));
  int e = errno;
  close(fd);
  return n == (ssize_t)strlen(s) ? 0 : -e;
}

static void wr_int(const char* path, int v) {
  char b[32];
  snprintf(b, sizeof(b), "%d\n", v);
  int r = wr(path, b);
  CHECK(r == 0, "write %s to %s: %d", b, path, r);
}

static void check_range(const char* path, int lo, int hi, int mode) {
  struct stat st;
  CHECK_OK(stat(path, &st));
  CHECK((st.st_mode & 07777) == mode, "%s mode %o want %o", path,
        st.st_mode & 07777, mode);
  int orig = rd(path);
  CHECK(orig >= lo && orig <= hi, "%s initial %d outside %d..%d", path, orig,
        lo, hi);
  int vals[] = {lo, hi, lo + 1};
  for (int i = 0; i < 3; i++) {
    wr_int(path, vals[i]);
    CHECK(rd(path) == vals[i], "%s reads %d after writing %d", path, rd(path),
          vals[i]);
  }
  char b[32];
  snprintf(b, sizeof(b), "%d\n", lo - 1);
  CHECK(wr(path, b) == -EINVAL, "%s: %d not EINVAL", path, lo - 1);
  snprintf(b, sizeof(b), "%d\n", hi + 1);
  CHECK(wr(path, b) == -EINVAL, "%s: %d not EINVAL", path, hi + 1);
  CHECK(wr(path, "x\n") == -EINVAL, "%s: junk not EINVAL", path);
  CHECK(rd(path) == lo + 1, "%s changed by a rejected write", path);
  wr_int(path, orig);
}

int main(void) {
  const char* kptr = "/proc/sys/kernel/kptr_restrict";
  struct stat st;
  CHECK_OK(stat(kptr, &st));
  CHECK((st.st_mode & 07777) == 0644, "kptr_restrict mode %o", st.st_mode & 07777);
  int orig = rd(kptr);
  CHECK(orig >= 0 && orig <= 2, "kptr_restrict initial %d", orig);
  for (int v = 0; v <= 2; v++) {
    wr_int(kptr, v);
    CHECK(rd(kptr) == v, "kptr_restrict reads %d after writing %d", rd(kptr), v);
  }
  CHECK(wr(kptr, "3\n") == -EINVAL, "kptr_restrict 3 not EINVAL");
  CHECK(wr(kptr, "-1\n") == -EINVAL, "kptr_restrict -1 not EINVAL");
  CHECK(wr(kptr, "abc\n") == -EINVAL, "kptr_restrict junk not EINVAL");
  CHECK(rd(kptr) == 2, "kptr_restrict changed by rejected writes");

  // Writing needs CAP_SYS_ADMIN even for a root that may open the file.
  pid_t p = fork();
  if (p == 0) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d) != 0) _exit(2);
    d[0].effective &= ~(1u << CAP_SYS_ADMIN);
    d[0].permitted &= ~(1u << CAP_SYS_ADMIN);
    d[0].inheritable &= ~(1u << CAP_SYS_ADMIN);
    if (syscall(SYS_capset, &h, d) != 0) _exit(3);
    int fd = open(kptr, O_WRONLY);
    if (fd < 0) _exit(4);
    errno = 0;
    ssize_t n = write(fd, "1\n", 2);
    _exit(n == -1 && errno == EPERM ? 0 : 5);
  }
  int status = 0;
  waitpid(p, &status, 0);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
        "write without CAP_SYS_ADMIN: child status %d", status);
  CHECK(rd(kptr) == 2, "kptr_restrict changed by an unprivileged write");
  wr_int(kptr, orig);

#ifdef __x86_64__
  check_range("/proc/sys/vm/mmap_rnd_bits", 28, 32, 0600);
  check_range("/proc/sys/vm/mmap_rnd_compat_bits", 8, 16, 0600);
#endif
  (void)is_gvisor;
  PARITY_DONE();
}
