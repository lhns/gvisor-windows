// reboot(2) inside a container: in a non-initial pid namespace it kills the
// namespace's init (SIGHUP for restart, SIGINT for halt/power off) and the
// caller exits. Android init's fatal path ends in reboot(). Only child pid
// namespaces are rebooted here, never the case's own.
#define _GNU_SOURCE
#include <linux/capability.h>
#include <sched.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

#define MAGIC1 0xfee1dead
#define MAGIC2 672274793
#define CMD_RESTART 0x01234567
#define CMD_HALT 0xCDEF0123
#define CMD_CAD_ON 0x89ABCDEF
#define CMD_CAD_OFF 0
#define CMD_POWER_OFF 0x4321FEDC
#define CMD_RESTART2 0xA1B2C3D4

static long reboot_(unsigned m1, unsigned m2, unsigned cmd, void *arg) {
  return syscall(SYS_reboot, m1, m2, cmd, arg);
}

// In a new pid namespace, as its init: a grandchild calls reboot(cmd); the
// init must die with sig. Returns 0 on success.
static int ns_reboot(unsigned cmd, void *arg, int want_sig) {
  fflush(stdout);
  pid_t p = syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0);
  if (p < 0) return 1;
  if (p == 0) {
    if (syscall(SYS_getpid) != 1) _exit(10);
    pid_t g = fork();
    if (g == 0) {
      reboot_(MAGIC1, MAGIC2, cmd, arg);
      _exit(11);  // reboot must not return
    }
    int st;
    waitpid(g, &st, 0);
    _exit(12);  // init was not killed
  }
  int st = 0;
  waitpid(p, &st, 0);
  if (!WIFSIGNALED(st)) return 2 + 100 * WEXITSTATUS(st);
  return WTERMSIG(st) == want_sig ? 0 : 3;
}

static int ns_errno(unsigned m1, unsigned m2, unsigned cmd, int drop_boot,
                    int want_errno) {
  fflush(stdout);
  pid_t p = syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0);
  if (p == 0) {
    if (drop_boot) {
      struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
      struct __user_cap_data_struct d[2];
      syscall(SYS_capget, &h, d);
      d[0].effective &= ~(1u << CAP_SYS_BOOT);
      if (syscall(SYS_capset, &h, d) != 0) _exit(20);
    }
    errno = 0;
    long r = reboot_(m1, m2, cmd, 0);
    _exit(r == -1 && errno == want_errno ? 0 : 21);
  }
  int st = 0;
  waitpid(p, &st, 0);
  return WIFEXITED(st) ? WEXITSTATUS(st) : 99;
}

int main(void) {
  int r;
  r = ns_reboot(CMD_RESTART, 0, SIGHUP);
  CHECK(r == 0, "RESTART: %d", r);
  r = ns_reboot(CMD_RESTART2, "arg", SIGHUP);
  CHECK(r == 0, "RESTART2: %d", r);
  r = ns_reboot(CMD_POWER_OFF, 0, SIGINT);
  CHECK(r == 0, "POWER_OFF: %d", r);
  r = ns_reboot(CMD_HALT, 0, SIGINT);
  CHECK(r == 0, "HALT: %d", r);

  // Other commands are refused in a child pid namespace.
  r = ns_errno(MAGIC1, MAGIC2, CMD_CAD_ON, 0, EINVAL);
  CHECK(r == 0, "CAD_ON: %d", r);
  r = ns_errno(MAGIC1, MAGIC2, CMD_CAD_OFF, 0, EINVAL);
  CHECK(r == 0, "CAD_OFF: %d", r);
  // Bad magic, and no CAP_SYS_BOOT (checked first).
  r = ns_errno(0, MAGIC2, CMD_RESTART, 0, EINVAL);
  CHECK(r == 0, "bad magic1: %d", r);
  r = ns_errno(MAGIC1, 1, CMD_RESTART, 0, EINVAL);
  CHECK(r == 0, "bad magic2: %d", r);
  r = ns_errno(MAGIC1, MAGIC2, CMD_RESTART, 1, EPERM);
  CHECK(r == 0, "no CAP_SYS_BOOT: %d", r);
  r = ns_errno(0, 0, CMD_RESTART, 1, EPERM);
  CHECK(r == 0, "no CAP_SYS_BOOT, bad magic: %d", r);
  PARITY_DONE();
}
