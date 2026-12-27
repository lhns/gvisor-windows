// timer_create / clock_nanosleep / clock_gettime on CLOCK_REALTIME_ALARM and
// CLOCK_BOOTTIME_ALARM (Android bt_stack_manager and AlarmManager). Linux 6.6
// kernel/time/alarmtimer.c: CAP_WAKE_ALARM is needed to create them.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/capability.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "parity.h"

#ifndef CLOCK_REALTIME_ALARM
#define CLOCK_REALTIME_ALARM 8
#define CLOCK_BOOTTIME_ALARM 9
#endif

static const int clocks[2] = {CLOCK_REALTIME_ALARM, CLOCK_BOOTTIME_ALARM};

static void check_fires(int clk) {
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGUSR1);
  sigprocmask(SIG_BLOCK, &set, NULL);
  struct sigevent sev = {0};
  sev.sigev_notify = SIGEV_SIGNAL;
  sev.sigev_signo = SIGUSR1;
  timer_t t;
  CHECK_OK(timer_create(clk, &sev, &t));
  struct itimerspec its = {{0, 0}, {0, 50 * 1000 * 1000}};
  CHECK_OK(timer_settime(t, 0, &its, NULL));
  struct timespec to = {2, 0};
  CHECK(sigtimedwait(&set, NULL, &to) == SIGUSR1, "timer clock %d did not fire", clk);
  // Absolute, periodic.
  struct timespec now;
  CHECK_OK(clock_gettime(clk, &now));
  its.it_value = now;
  its.it_value.tv_nsec += 30 * 1000 * 1000;
  if (its.it_value.tv_nsec >= 1000000000) {
    its.it_value.tv_sec++;
    its.it_value.tv_nsec -= 1000000000;
  }
  its.it_interval.tv_nsec = 20 * 1000 * 1000;
  CHECK_OK(timer_settime(t, TIMER_ABSTIME, &its, NULL));
  CHECK(sigtimedwait(&set, NULL, &to) == SIGUSR1, "abs timer clock %d", clk);
  CHECK(sigtimedwait(&set, NULL, &to) == SIGUSR1, "periodic timer clock %d", clk);
  CHECK_OK(timer_delete(t));
}

int main(void) {
  for (int i = 0; i < 2; i++) {
    int clk = clocks[i];
    // The brief of the census: a privileged process creates them.
    timer_t t;
    errno = 0;
    if (timer_create(clk, NULL, &t) != 0 && errno == EOPNOTSUPP)
      SKIP("no alarmtimer RTC on this kernel");
    CHECK_OK(timer_delete(t));
    check_fires(clk);

    // clock_gettime / clock_getres need no capability.
    struct timespec ts;
    CHECK_OK(clock_gettime(clk, &ts));
    CHECK_OK(clock_getres(clk, &ts));
    CHECK(ts.tv_sec == 0 && ts.tv_nsec == 1, "res %ld.%09ld", (long)ts.tv_sec, ts.tv_nsec);

    // clock_nanosleep (relative and absolute).
    struct timespec d = {0, 20 * 1000 * 1000}, a;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    CHECK(clock_nanosleep(clk, 0, &d, NULL) == 0, "nanosleep clock %d", clk);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    CHECK(ms >= 15 && ms < 1000, "slept %ld ms", ms);
    clock_gettime(clk, &a);
    a.tv_nsec += 20 * 1000 * 1000;
    if (a.tv_nsec >= 1000000000) { a.tv_sec++; a.tv_nsec -= 1000000000; }
    CHECK(clock_nanosleep(clk, TIMER_ABSTIME, &a, NULL) == 0, "abs nanosleep clock %d", clk);
    // They cannot be set.
    CHECK_ERRNO(clock_settime(clk, &ts), EINVAL);

    // Without CAP_WAKE_ALARM: EPERM for timer_create and clock_nanosleep.
    pid_t pid = fork();
    if (pid == 0) {
      if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) _exit(2);
      errno = 0;
      long r = timer_create(clk, NULL, &t);
      if (r != -1 || errno != EPERM) {
        printf("FAIL unpriv timer_create clock %d: %ld errno %d\n", clk, r, errno);
        _exit(1);
      }
      int e = clock_nanosleep(clk, 0, &d, NULL);
      if (e != EPERM) {
        printf("FAIL unpriv clock_nanosleep clock %d: %d\n", clk, e);
        _exit(1);
      }
      if (clock_gettime(clk, &ts) != 0) {
        printf("FAIL unpriv clock_gettime clock %d errno %d\n", clk, errno);
        _exit(1);
      }
      _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "unprivileged child status %#x", status);
  }
  PARITY_DONE();
}
