// Unprivileged legs for the parity cases: the case runs as root in a
// privileged container and forks children that give up privilege in one of
// three ways, then check what the kernel (or the Sentry) allows.
//   LEG_UID    uid 65534 (no capabilities)
//   LEG_NOCAP  uid 0, CAP_SYS_ADMIN removed from every set and the bounding set
//   LEG_USERNS uid 65534 that unshares user and mount namespaces and maps itself
//              to root there: all capabilities, but only in its own namespace
#ifndef UNPRIV_UTIL_H
#define UNPRIV_UTIL_H

#define _GNU_SOURCE
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

enum { LEG_UID, LEG_NOCAP, LEG_USERNS, NLEGS };
static const char *const leg_name[NLEGS] = {"uid", "nocap", "userns"};
static int leg;

// W(uid, nocap, userns): the expected result of the current leg.
#define W(a, b, c) (leg == LEG_UID ? (a) : leg == LEG_NOCAP ? (b) : (c))

static int write_file(const char *path, const char *s) {
  int fd = open(path, O_WRONLY);
  if (fd < 0) {
    printf("open %s: errno %d (%s)\n", path, errno, strerror(errno));
    return -1;
  }
  ssize_t n = write(fd, s, strlen(s));
  close(fd);
  return n == (ssize_t)strlen(s) ? 0 : -1;
}

static int become_nobody(void) {
  if (setgroups(0, NULL) < 0) return -1;
  if (setresgid(65534, 65534, 65534) < 0) return -1;
  if (setresuid(65534, 65534, 65534) < 0) return -1;
  prctl(PR_SET_DUMPABLE, 1);  // so that /proc/self/uid_map is ours to write
  return 0;
}

static int drop_sys_admin_everywhere(void) {
  struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
  struct __user_cap_data_struct d[2];
  if (syscall(SYS_capget, &h, d) < 0) return -1;
  d[0].effective &= ~(1u << CAP_SYS_ADMIN);
  d[0].permitted &= ~(1u << CAP_SYS_ADMIN);
  d[0].inheritable &= ~(1u << CAP_SYS_ADMIN);
  if (syscall(SYS_capset, &h, d) < 0) return -1;
  return prctl(PR_CAPBSET_DROP, CAP_SYS_ADMIN, 0, 0, 0);
}

static int enter_userns(void) {
  if (become_nobody() < 0) return -1;
  if (unshare(CLONE_NEWUSER | CLONE_NEWNS) < 0) {
    printf("unshare(CLONE_NEWUSER|CLONE_NEWNS): errno %d (%s)\n", errno, strerror(errno));
    return -1;
  }
  prctl(PR_SET_DUMPABLE, 1);  // unshare reset it; the map files are owned by root otherwise
  if (write_file("/proc/self/setgroups", "deny") < 0) return -1;
  if (write_file("/proc/self/uid_map", "0 65534 1") < 0) return -1;
  if (write_file("/proc/self/gid_map", "0 65534 1") < 0) return -1;
  return 0;
}

static int enter_leg(int l) {
  leg = l;
  switch (l) {
    case LEG_UID: return become_nobody();
    case LEG_NOCAP: return drop_sys_admin_everywhere();
    default: return enter_userns();
  }
}

// run_leg forks, enters the leg and runs fn in the child; the parent checks
// the child's exit status.
static void run_leg(int l, void (*fn)(void)) {
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    parity_failed = 0;
    if (enter_leg(l) < 0) {
      printf("FAIL leg %s: cannot enter: errno %d (%s)\n", leg_name[l], errno, strerror(errno));
      exit(2);
    }
    fn();
    exit(parity_failed ? 1 : 0);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "leg %s: child status %#x", leg_name[l], st);
}

// OP(want, expr): expr must succeed (want 0: result >= 0) or fail with errno
// want. Every result is printed, so a native run documents the rule.
#define OP(want, expr)                                                       \
  do {                                                                       \
    errno = 0;                                                               \
    long r_ = (long)(expr);                                                  \
    int e_ = r_ < 0 ? errno : 0;                                             \
    int w_ = (want);                                                         \
    printf("OBS %-6s %s -> %ld errno %d (want %d)\n", leg_name[leg], #expr, r_, e_, w_); \
    if (w_ == 0 ? r_ < 0 : (r_ != -1 || e_ != w_)) {                         \
      printf("FAIL %s:%d: %s: leg %s: got %ld errno %d, want %s%d\n", __FILE__, __LINE__, #expr, \
             leg_name[leg], r_, e_, w_ ? "errno " : "success ", w_);        \
      parity_failed = 1;                                                     \
    }                                                                        \
  } while (0)

#endif
