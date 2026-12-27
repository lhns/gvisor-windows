// Real-time scheduling policies as Android uses them: surfaceflinger aborts on
// sched_get_priority_min/max (BBinder::setMinSchedulerPolicy) and set_sched_policy
// calls sched_setscheduler(SCHED_FIFO/RR). Only stored and reported values are
// compared; nothing here depends on real-time scheduling actually happening.
#define _GNU_SOURCE
#include <sched.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

#ifndef SCHED_RESET_ON_FORK
#define SCHED_RESET_ON_FORK 0x40000000
#endif
#define SCHED_DEADLINE_ 6

struct attr {
  uint32_t size, policy;
  uint64_t flags;
  int32_t nice;
  uint32_t priority;
  uint64_t runtime, deadline, period;
  uint32_t util_min, util_max;
};

static int setattr(int pid, struct attr* a) {
  return syscall(SYS_sched_setattr, pid, a, 0);
}
static int getattr(int pid, struct attr* a) {
  memset(a, 0, sizeof(*a));
  return syscall(SYS_sched_getattr, pid, a, sizeof(*a), 0);
}

static int setsched(int policy, int prio) {
  struct sched_param p = {.sched_priority = prio};
  return sched_setscheduler(0, policy, &p);
}
static int getprio(void) {
  struct sched_param p = {.sched_priority = -1};
  if (sched_getparam(0, &p) < 0) return -1000;
  return p.sched_priority;
}

static void check_priorities(void) {
  static const struct { int pol, min, max; } t[] = {
      {SCHED_OTHER, 0, 0}, {SCHED_FIFO, 1, 99}, {SCHED_RR, 1, 99},
      {SCHED_BATCH, 0, 0}, {SCHED_IDLE, 0, 0},  {SCHED_DEADLINE_, 0, 0},
  };
  for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
    CHECK(sched_get_priority_min(t[i].pol) == t[i].min, "min policy %d",
          t[i].pol);
    CHECK(sched_get_priority_max(t[i].pol) == t[i].max, "max policy %d",
          t[i].pol);
  }
  CHECK_ERRNO(sched_get_priority_min(4), EINVAL);
  CHECK_ERRNO(sched_get_priority_max(4), EINVAL);
  CHECK_ERRNO(sched_get_priority_min(-1), EINVAL);
  CHECK_ERRNO(sched_get_priority_max(100), EINVAL);
}

static void check_root(void) {
  CHECK_OK(setsched(SCHED_FIFO, 1));
  CHECK(sched_getscheduler(0) == SCHED_FIFO, "fifo 1 policy");
  CHECK(getprio() == 1, "fifo 1 prio %d", getprio());
  CHECK_OK(setsched(SCHED_FIFO, 99));
  CHECK(getprio() == 99, "fifo 99 prio %d", getprio());
  CHECK_ERRNO(setsched(SCHED_FIFO, 0), EINVAL);
  CHECK_ERRNO(setsched(SCHED_FIFO, 100), EINVAL);
  CHECK_ERRNO(setsched(SCHED_FIFO, -1), EINVAL);
  CHECK_ERRNO(setsched(SCHED_OTHER, 1), EINVAL);
  CHECK(getprio() == 99, "failed set changed prio");

  CHECK_OK(setsched(SCHED_RR, 1));
  CHECK(sched_getscheduler(0) == SCHED_RR, "rr policy");
  CHECK(getprio() == 1, "rr prio");
  CHECK_OK(setsched(SCHED_RR, 99));
  CHECK(getprio() == 99, "rr prio 99");
  CHECK_ERRNO(setsched(SCHED_RR, 100), EINVAL);

  // sched_setparam keeps the policy.
  struct sched_param p = {.sched_priority = 42};
  CHECK_OK(sched_setparam(0, &p));
  CHECK(sched_getscheduler(0) == SCHED_RR, "setparam kept policy");
  CHECK(getprio() == 42, "setparam prio");
  p.sched_priority = 0;
  CHECK_ERRNO(sched_setparam(0, &p), EINVAL);

  // Fork inherits policy and priority.
  CHECK_OK(setsched(SCHED_FIFO, 10));
  pid_t c = fork();
  if (c == 0) {
    _exit(sched_getscheduler(0) == SCHED_FIFO && getprio() == 10 ? 0 : 1);
  }
  int st;
  waitpid(c, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child inherits fifo 10");

  // RESET_ON_FORK: reads back with the flag; the child is back to OTHER and
  // the flag is cleared in the child, kept in the parent.
  CHECK_OK(setsched(SCHED_FIFO | SCHED_RESET_ON_FORK, 5));
  CHECK(sched_getscheduler(0) == (SCHED_FIFO | SCHED_RESET_ON_FORK),
        "reset flag readback %d", sched_getscheduler(0));
  c = fork();
  if (c == 0) {
    _exit(sched_getscheduler(0) == SCHED_OTHER && getprio() == 0 ? 0 : 1);
  }
  waitpid(c, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "reset_on_fork child");
  CHECK(sched_getscheduler(0) == (SCHED_FIFO | SCHED_RESET_ON_FORK),
        "parent keeps reset flag");

  // sched_setattr / sched_getattr.
  CHECK_OK(setsched(SCHED_OTHER, 0));
  struct attr a = {.size = sizeof(a), .policy = SCHED_RR, .priority = 33};
  CHECK_OK(setattr(0, &a));
  struct attr g;
  CHECK_OK(getattr(0, &g));
  CHECK(g.policy == SCHED_RR && g.priority == 33, "getattr %u %u", g.policy,
        g.priority);
  CHECK(sched_getscheduler(0) == SCHED_RR && getprio() == 33, "attr vs sched");
  a.policy = SCHED_FIFO;
  a.priority = 0;
  CHECK_ERRNO(setattr(0, &a), EINVAL);
  a.priority = 100;
  CHECK_ERRNO(setattr(0, &a), EINVAL);
  a.policy = SCHED_FIFO;
  a.priority = 7;
  a.flags = 1;  // SCHED_FLAG_RESET_ON_FORK
  CHECK_OK(setattr(0, &a));
  CHECK_OK(getattr(0, &g));
  CHECK(g.policy == SCHED_FIFO && g.priority == 7 && (g.flags & 1),
        "getattr reset %u %u %llu", g.policy, g.priority,
        (unsigned long long)g.flags);
  CHECK(sched_getscheduler(0) == (SCHED_FIFO | SCHED_RESET_ON_FORK),
        "attr reset visible in getscheduler");
  // Back to normal, with nice untouched.
  a = (struct attr){.size = sizeof(a), .policy = SCHED_OTHER};
  CHECK_OK(setattr(0, &a));
  CHECK(sched_getscheduler(0) == SCHED_OTHER && getprio() == 0, "back normal");
}

// In a child with uid 65534 and RLIMIT_RTPRIO = lim.
static int unpriv(rlim_t lim) {
  pid_t c = fork();
  if (c == 0) {
    struct rlimit r = {lim, lim};
    if (setrlimit(RLIMIT_RTPRIO, &r) < 0) _exit(10);
    if (setresgid(65534, 65534, 65534) < 0) _exit(11);
    if (setresuid(65534, 65534, 65534) < 0) _exit(12);
    if (lim == 0) {
      errno = 0;
      if (setsched(SCHED_FIFO, 1) != -1 || errno != EPERM) _exit(20);
      errno = 0;
      if (setsched(SCHED_RR, 1) != -1 || errno != EPERM) _exit(21);
      if (setsched(SCHED_OTHER, 0) != 0) _exit(22);
    } else {
      if (setsched(SCHED_FIFO, 50) != 0) _exit(30);
      if (getprio() != 50 || sched_getscheduler(0) != SCHED_FIFO) _exit(31);
      errno = 0;
      if (setsched(SCHED_FIFO, 51) != -1 || errno != EPERM) _exit(32);
      errno = 0;
      if (setsched(SCHED_RR, 51) != -1 || errno != EPERM) _exit(33);
      if (setsched(SCHED_RR, 20) != 0) _exit(34);
      struct sched_param p = {.sched_priority = 51};
      errno = 0;
      if (sched_setparam(0, &p) != -1 || errno != EPERM) _exit(35);
      p.sched_priority = 5;
      if (sched_setparam(0, &p) != 0 || getprio() != 5) _exit(36);
      errno = 0;
      if (setsched(SCHED_FIFO, 100) != -1 || errno != EINVAL) _exit(37);
      // An RT task may always go back to normal.
      if (setsched(SCHED_OTHER, 0) != 0) _exit(38);
    }
    _exit(0);
  }
  int st;
  waitpid(c, &st, 0);
  return WIFEXITED(st) ? WEXITSTATUS(st) : 255;
}

int main(void) {
  if (geteuid() != 0) SKIP("needs root");
  check_priorities();
  if (setsched(SCHED_FIFO, 1) < 0 && errno == EPERM)
    SKIP("real-time scheduling not permitted here");
  setsched(SCHED_OTHER, 0);
  check_root();
  int r = unpriv(0);
  CHECK(r == 0, "unprivileged, RLIMIT_RTPRIO 0: child exit %d", r);
  r = unpriv(50);
  CHECK(r == 0, "unprivileged, RLIMIT_RTPRIO 50: child exit %d", r);
  PARITY_DONE();
}
