// PR_SET_SECUREBITS with the *_LOCKED bits (Android init sets them before
// exec'ing capability-holding services): locks, CAP_SETPCAP, NOROOT on exec,
// NO_CAP_AMBIENT_RAISE, inheritance across fork and exec.
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_RAISE 2
#endif
#define SB_NOROOT 0x1
#define SB_NOROOT_LOCKED 0x2
#define SB_NO_SETUID_FIXUP 0x4
#define SB_NO_SETUID_FIXUP_LOCKED 0x8
#define SB_KEEP_CAPS 0x10
#define SB_KEEP_CAPS_LOCKED 0x20
#define SB_NO_CAP_AMBIENT_RAISE 0x40
#define SB_NO_CAP_AMBIENT_RAISE_LOCKED 0x80
#define SB_ALL 0xff

static int sb_get(void) { return prctl(PR_GET_SECUREBITS); }
static long sb_set(unsigned long v) { return prctl(PR_SET_SECUREBITS, v); }

static void caps(unsigned long long *eff, unsigned long long *prm) {
  char line[256];
  FILE *f = fopen("/proc/self/status", "r");
  *eff = *prm = ~0ULL;
  while (f && fgets(line, sizeof line, f)) {
    if (!strncmp(line, "CapEff:", 7)) *eff = strtoull(line + 7, 0, 16);
    if (!strncmp(line, "CapPrm:", 7)) *prm = strtoull(line + 7, 0, 16);
  }
  if (f) fclose(f);
}

static void capset_drop_setpcap(void) {
  struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
  struct __user_cap_data_struct d[2];
  syscall(SYS_capget, &h, d);
  d[0].effective &= ~(1u << CAP_SETPCAP);
  CHECK_OK(syscall(SYS_capset, &h, d));
}

// Runs fn in a forked child; its exit status is the verdict.
static void in_child(const char *name, int (*fn)(void)) {
  fflush(stdout);
  pid_t p = fork();
  if (p == 0) _exit(fn());
  int st = 0;
  waitpid(p, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "%s: status %#x", name, st);
}

static int t_all_bits(void) {
  if (sb_get() != 0) return 1;
  if (sb_set(SB_ALL) != 0) return 2;
  if (sb_get() != SB_ALL) return 3;
  // Locked bits cannot change; locks cannot be cleared.
  errno = 0;
  if (sb_set(SB_ALL & ~SB_NOROOT) != -1 || errno != EPERM) return 4;
  errno = 0;
  if (sb_set(SB_ALL & ~SB_NOROOT_LOCKED) != -1 || errno != EPERM) return 5;
  errno = 0;
  if (sb_set(0) != -1 || errno != EPERM) return 6;
  errno = 0;
  if (prctl(PR_SET_KEEPCAPS, 0) != -1 || errno != EPERM) return 7;
  // Setting the same value again is fine.
  if (sb_set(SB_ALL) != 0) return 8;
  // Unknown bits (0x100.. exist on 6.14+ kernels, so use a high one).
  errno = 0;
  if (sb_set(SB_ALL | (1 << 30)) != -1 || errno != EPERM) return 9;
  return 0;
}

static int t_partial_lock(void) {
  // Lock only NO_SETUID_FIXUP; other bits stay changeable.
  if (sb_set(SB_NO_SETUID_FIXUP | SB_NO_SETUID_FIXUP_LOCKED) != 0) return 1;
  if (sb_set(SB_NO_SETUID_FIXUP | SB_NO_SETUID_FIXUP_LOCKED | SB_NOROOT) != 0)
    return 2;
  errno = 0;
  if (sb_set(SB_NOROOT) != -1 || errno != EPERM) return 3;
  // Lock bit can be set without setting its bit.
  if (sb_set(SB_NO_SETUID_FIXUP | SB_NO_SETUID_FIXUP_LOCKED | SB_NOROOT |
             SB_KEEP_CAPS_LOCKED) != 0)
    return 4;
  if (sb_get() != (SB_NO_SETUID_FIXUP | SB_NO_SETUID_FIXUP_LOCKED | SB_NOROOT |
                   SB_KEEP_CAPS_LOCKED))
    return 5;
  // Inherited across fork.
  pid_t p = fork();
  if (p == 0) _exit(sb_get() == (SB_NO_SETUID_FIXUP | SB_NO_SETUID_FIXUP_LOCKED |
                                 SB_NOROOT | SB_KEEP_CAPS_LOCKED)
                        ? 0
                        : 1);
  int st;
  waitpid(p, &st, 0);
  return WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : 6;
}

static int t_no_setpcap(void) {
  capset_drop_setpcap();
  errno = 0;
  if (sb_set(SB_NOROOT) != -1 || errno != EPERM) return 1;
  return 0;
}

static int t_setuid_fixup(void) {
  if (sb_set(SB_NO_SETUID_FIXUP) != 0) return 1;
  if (setresuid(1000, 1000, 1000) != 0) return 2;
  unsigned long long eff, prm;
  caps(&eff, &prm);
  return eff != 0 && prm != 0 ? 0 : 3;
}

static int t_ambient(void) {
  struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
  struct __user_cap_data_struct d[2];
  syscall(SYS_capget, &h, d);
  d[0].inheritable |= 1u << CAP_NET_RAW;
  if (syscall(SYS_capset, &h, d) != 0) return 1;
  if (sb_set(SB_NO_CAP_AMBIENT_RAISE) != 0) return 2;
  errno = 0;
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_RAW, 0, 0) != -1 ||
      errno != EPERM)
    return 3;
  return 0;
}

static int t_ambient_ok(void) {
  struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
  struct __user_cap_data_struct d[2];
  syscall(SYS_capget, &h, d);
  d[0].inheritable |= 1u << CAP_NET_RAW;
  if (syscall(SYS_capset, &h, d) != 0) return 1;
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_RAW, 0, 0) == 0) return 0;
  unsigned long long eff, prm;
  caps(&eff, &prm);
  printf("ambient raise: errno %d CapEff %llx CapPrm %llx\n", errno, eff, prm);
  fflush(stdout);
  return 2;
}

// Exec'd helper: NOROOT|LOCKED persisted (KEEP_CAPS cleared) and root got no
// capabilities from the exec.
static int helper(void) {
  unsigned long long eff, prm;
  caps(&eff, &prm);
  printf("helper: securebits %#x CapEff %llx CapPrm %llx uid %d\n", sb_get(), eff,
         prm, getuid());
  if (sb_get() != (SB_NOROOT | SB_NOROOT_LOCKED | SB_KEEP_CAPS_LOCKED)) return 1;
  if (eff != 0 || prm != 0) return 2;
  errno = 0;
  if (sb_set(0) != -1) return 3;  // no CAP_SETPCAP any more, and locked
  return 0;
}

static int t_noroot_exec(void) {
  if (sb_set(SB_NOROOT | SB_NOROOT_LOCKED | SB_KEEP_CAPS | SB_KEEP_CAPS_LOCKED) !=
      0)
    return 1;
  execl("/proc/self/exe", "x", "helper", (char *)0);
  return 2;
}

// Without NOROOT the same exec keeps root's capabilities.
static int t_root_exec(void) {
  execl("/proc/self/exe", "x", "helper-root", (char *)0);
  return 2;
}

static int helper_root(void) {
  unsigned long long eff, prm;
  caps(&eff, &prm);
  return eff != 0 && prm != 0 && sb_get() == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "helper")) return helper();
  if (argc > 1 && !strcmp(argv[1], "helper-root")) return helper_root();
  in_child("all bits and locks", t_all_bits);
  in_child("partial lock and fork", t_partial_lock);
  in_child("no CAP_SETPCAP", t_no_setpcap);
  in_child("NO_SETUID_FIXUP", t_setuid_fixup);
  in_child("ambient raise ok", t_ambient_ok);
  in_child("NO_CAP_AMBIENT_RAISE", t_ambient);
  in_child("NOROOT exec", t_noroot_exec);
  in_child("root exec", t_root_exec);
  PARITY_DONE();
}
