// Who may create a userfaultfd (ADR 0081; Linux 6.6 userfaultfd_syscall_allowed
// and vm.unprivileged_userfaultfd): UFFD_USER_MODE_ONLY is always allowed; a
// plain one needs CAP_SYS_PTRACE or the sysctl.
#include "uffd.h"
#include <linux/capability.h>
#include <sys/prctl.h>

#define SYSCTL "/proc/sys/vm/unprivileged_userfaultfd"

static int rd(char *out, size_t n) {
  int fd = open(SYSCTL, O_RDONLY);
  if (fd < 0) return -1;
  ssize_t r = read(fd, out, n - 1);
  close(fd);
  if (r < 0) return -1;
  out[r] = 0;
  return 0;
}
static int wr(const char *s) {
  int fd = open(SYSCTL, O_WRONLY);
  if (fd < 0) return -1;
  ssize_t r = write(fd, s, strlen(s));
  int e = errno;
  close(fd);
  errno = e;
  return r == (ssize_t)strlen(s) ? 0 : -1;
}

// Child: drop to uid 65534 (leg 0) or just CAP_SYS_PTRACE (leg 1), then try
// the plain and the user-mode-only forms. Exit code bits say what failed.
// want_plain: whether a plain userfaultfd is expected to work.
static int child(int leg, int want_plain) {
  if (leg == 0) {
    if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) return 100;
  } else {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d)) return 101;
    for (int i = 0; i < 2; i++) {
      uint32_t bit = (i == 0) ? (1u << CAP_SYS_PTRACE) : 0;
      d[i].effective &= ~bit;
      d[i].permitted &= ~bit;
      d[i].inheritable &= ~bit;
    }
    if (syscall(SYS_capset, &h, d)) return 102;
  }
  int bad = 0;
  long f = uffd_new(O_CLOEXEC);
  if (want_plain ? f < 0 : !(f < 0 && errno == EPERM)) bad |= 1;
  if (f >= 0) close((int)f);
  long u = uffd_new(O_CLOEXEC | UFFD_USER_MODE_ONLY);
  if (u < 0) bad |= 2;
  if (u >= 0) close((int)u);
  // Only root writes the sysctl.
  int w = open(SYSCTL, O_WRONLY);
  if (leg == 0 && !(w < 0 && errno == EACCES)) bad |= 4;
  if (w >= 0) close(w);
  return bad;
}

static void run(int leg, int want_plain, const char *what) {
  pid_t pid = fork();
  if (pid == 0) _exit(child(leg, want_plain));
  int st = 0;
  waitpid(pid, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "%s leg %d: status %x", what, leg, st);
}

int main(void) {
  char old[16];
  if (rd(old, sizeof(old)) != 0) {
    printf("FAIL %s: errno %d (%s)\n", SYSCTL, errno, strerror(errno));
    return 1;
  }
  CHECK(strcmp(old, "0\n") == 0 || strcmp(old, "1\n") == 0, "sysctl reads %s", old);
  CHECK_ERRNO(wr("2"), EINVAL);
  CHECK_ERRNO(wr("-1"), EINVAL);

  CHECK_OK(wr("0"));
  char cur[16];
  CHECK(rd(cur, sizeof(cur)) == 0 && strcmp(cur, "0\n") == 0, "reads %s", cur);
  run(0, 0, "sysctl 0");
  run(1, 0, "sysctl 0");
  CHECK_OK(wr("1"));
  CHECK(rd(cur, sizeof(cur)) == 0 && strcmp(cur, "1\n") == 0, "reads %s", cur);
  run(0, 1, "sysctl 1");
  run(1, 1, "sysctl 1");

  wr(old[0] == '1' ? "1" : "0");
  PARITY_DONE();
}
