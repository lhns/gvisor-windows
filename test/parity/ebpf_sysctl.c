#define _GNU_SOURCE
// /proc/sys/kernel/unprivileged_bpf_disabled: values 0..2, writing needs
// CAP_SYS_ADMIN (checked at write time), file mode 0644. The sticky value 1 is
// never written here: it would stay on the runner.
// parity-runsc-flags: --ebpf
#include <linux/capability.h>
#include <sys/prctl.h>

#include "ebpf.h"

#define PATH "/proc/sys/kernel/unprivileged_bpf_disabled"

static int read_value(void) {
  char b[16] = {0};
  int fd = open(PATH, O_RDONLY);
  if (fd < 0) return -1;
  ssize_t n = read(fd, b, sizeof(b) - 1);
  close(fd);
  return n > 0 ? atoi(b) : -2;
}

static long write_str(const char* s) {
  int fd = open(PATH, O_WRONLY);
  if (fd < 0) return -1;
  long r = write(fd, s, strlen(s));
  int e = errno;
  close(fd);
  errno = e;
  return r;
}

int main(void) {
  int v = read_value();
  CHECK(v >= 0 && v <= 2, "initial value %d", v);
  struct stat st;
  CHECK_OK(stat(PATH, &st));
  CHECK((st.st_mode & 07777) == 0644 && st.st_uid == 0, "mode %o uid %u", st.st_mode, st.st_uid);

  CHECK_ERRNO(write_str("3\n"), EINVAL);
  CHECK_ERRNO(write_str("-1\n"), EINVAL);
  CHECK_ERRNO(write_str("x\n"), EINVAL);
  CHECK(read_value() == v, "rejected writes change nothing");

  if (v != 1) {
    CHECK(write_str("0\n") == 2, "write 0");
    CHECK(read_value() == 0, "reads back 0");
    char b[4];
    snprintf(b, sizeof(b), "%d\n", v);
    CHECK(write_str(b) == 2, "restore %d", v);
    CHECK(read_value() == v, "restored");
  }

  // Without CAP_SYS_ADMIN the open succeeds (root owns the file) but the
  // write is EPERM.
  int fd = open(PATH, O_WRONLY);
  CHECK(fd >= 0, "open for write");
  if (fd >= 0) {
    struct __user_cap_header_struct h = {.version = _LINUX_CAPABILITY_VERSION_3, .pid = 0};
    struct __user_cap_data_struct d[2];
    memset(d, 0, sizeof(d));
    CHECK_OK(syscall(SYS_capset, &h, d));
    errno = 0;
    long r = write(fd, "0\n", 2);
    CHECK(r == -1 && errno == EPERM, "write without CAP_SYS_ADMIN: r=%ld", r);
  }
  PARITY_DONE();
}
