// reboot(2) from the sandbox's root pid namespace: gVisor refuses it with
// EPERM, as if CAP_SYS_BOOT were missing (checked before the magic numbers),
// and the caller keeps running. All containers of a podman-portable engine
// share one sandbox; a --privileged --pid=host container is in its root pid
// namespace, and rebooting it would end the engine. Child pid namespaces keep
// Linux's behaviour (reboot_pidns.c). Natively the container is itself a
// child pid namespace, so there is no native control.
// parity-runsc-only: the sandbox's root pid namespace exists only under runsc
#define _GNU_SOURCE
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
#define CMD_POWER_OFF 0x4321FEDC
#define CMD_RESTART2 0xA1B2C3D4

static long reboot_(unsigned m1, unsigned m2, unsigned cmd, void *arg) {
  return syscall(SYS_reboot, m1, m2, cmd, arg);
}

int main(void) {
  CHECK(getpid() == 1, "not the namespace init: pid %d", getpid());
  // From init itself, then from a child.
  CHECK_ERRNO(reboot_(MAGIC1, MAGIC2, CMD_RESTART, 0), EPERM);
  fflush(stdout);
  pid_t p = fork();
  if (p == 0) {
    int bad = 0;
    unsigned cmds[] = {CMD_RESTART, CMD_RESTART2, CMD_HALT, CMD_POWER_OFF,
                       CMD_CAD_ON};
    for (unsigned i = 0; i < sizeof cmds / sizeof cmds[0]; i++) {
      errno = 0;
      if (reboot_(MAGIC1, MAGIC2, cmds[i], "arg") != -1 || errno != EPERM)
        bad |= 1 << i;
    }
    errno = 0;
    if (reboot_(0, 0, CMD_RESTART, 0) != -1 || errno != EPERM) bad |= 1 << 6;
    _exit(bad);
  }
  int st = 0;
  CHECK_OK(waitpid(p, &st, 0));
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child status %#x", st);
  // Still here, and so is the child we can make now.
  p = fork();
  if (p == 0) _exit(0);
  CHECK_OK(waitpid(p, &st, 0));
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "late child status %#x", st);
  PARITY_DONE();
}
