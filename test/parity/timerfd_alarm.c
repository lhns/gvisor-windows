// timerfd_create with CLOCK_REALTIME_ALARM / CLOCK_BOOTTIME_ALARM (Android's
// AlarmManager creates both): need CAP_WAKE_ALARM, otherwise behave as the
// base clock.
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/capability.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "parity.h"

#ifndef CLOCK_REALTIME_ALARM
#define CLOCK_REALTIME_ALARM 8
#endif
#ifndef CLOCK_BOOTTIME_ALARM
#define CLOCK_BOOTTIME_ALARM 9
#endif
#ifndef TFD_TIMER_CANCEL_ON_SET
#define TFD_TIMER_CANCEL_ON_SET (1 << 1)
#endif

static void check_clock(int clk, int base) {
  int fd = timerfd_create(clk, 0);
  CHECK(fd >= 0, "create clock %d", clk);
  if (fd < 0) return;

  // Relative timer.
  struct itimerspec its = {{0, 0}, {0, 20 * 1000 * 1000}};
  CHECK_OK(timerfd_settime(fd, 0, &its, NULL));
  uint64_t n = 0;
  CHECK(read(fd, &n, 8) == 8 && n == 1, "relative read n=%llu",
        (unsigned long long)n);

  // Absolute timer on the base clock's timeline.
  struct timespec now;
  clock_gettime(base, &now);
  struct itimerspec abs = {{0, 0}, now};
  abs.it_value.tv_nsec += 20 * 1000 * 1000;
  if (abs.it_value.tv_nsec >= 1000000000) {
    abs.it_value.tv_sec++;
    abs.it_value.tv_nsec -= 1000000000;
  }
  CHECK_OK(timerfd_settime(fd, TFD_TIMER_ABSTIME, &abs, NULL));
  n = 0;
  CHECK(read(fd, &n, 8) == 8 && n == 1, "absolute read n=%llu",
        (unsigned long long)n);

  // gettime of a disarmed one-shot timer reads zero.
  struct itimerspec cur = {{1, 1}, {1, 1}};
  CHECK_OK(timerfd_gettime(fd, &cur));
  CHECK(cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec == 0, "gettime");

  // Periodic: at least two expirations accumulate.
  struct itimerspec per = {{0, 10 * 1000 * 1000}, {0, 10 * 1000 * 1000}};
  CHECK_OK(timerfd_settime(fd, 0, &per, NULL));
  usleep(60 * 1000);
  n = 0;
  CHECK(read(fd, &n, 8) == 8 && n >= 2, "periodic n=%llu",
        (unsigned long long)n);

  // CANCEL_ON_SET is accepted with ABSTIME.
  clock_gettime(base, &now);
  struct itimerspec far = {{0, 0}, now};
  far.it_value.tv_sec += 1000;
  CHECK_OK(timerfd_settime(fd, TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET,
                           &far, NULL));
  close(fd);

  // Flags are honoured.
  fd = timerfd_create(clk, TFD_NONBLOCK | TFD_CLOEXEC);
  CHECK(fd >= 0, "create flags clock %d", clk);
  if (fd >= 0) {
    CHECK_ERRNO(read(fd, &n, 8), EAGAIN);
    CHECK((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0, "cloexec");
    close(fd);
  }
}

static int unprivileged_child(void) {
  struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
  struct __user_cap_data_struct d[2];
  syscall(SYS_capget, &h, d);
  d[1].effective &= ~(1u << (CAP_WAKE_ALARM - 32));
  if (syscall(SYS_capset, &h, d) != 0) return 2;
  CHECK_ERRNO(timerfd_create(CLOCK_REALTIME_ALARM, 0), EPERM);
  CHECK_ERRNO(timerfd_create(CLOCK_BOOTTIME_ALARM, 0), EPERM);
  // The base clocks stay available.
  int fd = timerfd_create(CLOCK_BOOTTIME, 0);
  CHECK(fd >= 0, "boottime without cap");
  if (fd >= 0) close(fd);
  return parity_failed;
}

int main(void) {
  check_clock(CLOCK_REALTIME_ALARM, CLOCK_REALTIME);
  check_clock(CLOCK_BOOTTIME_ALARM, CLOCK_BOOTTIME);

  CHECK_ERRNO(timerfd_create(10, 0), EINVAL);
  CHECK_ERRNO(timerfd_create(CLOCK_PROCESS_CPUTIME_ID, 0), EINVAL);
  CHECK_ERRNO(timerfd_create(CLOCK_REALTIME_ALARM, 0x40000000), EINVAL);

  fflush(stdout);
  pid_t p = fork();
  if (p == 0) _exit(unprivileged_child());
  int st = 0;
  waitpid(p, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "unprivileged child: %#x", st);
  PARITY_DONE();
}
