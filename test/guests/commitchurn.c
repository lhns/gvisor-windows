// Process churn for the host commit hog test (ADR 0074; sentryguest -commit-floor with
// tools/windows/commithog): for argv[1] seconds (default 60) fork children, up to 4 at
// a time, each of which commits and touches 16 MiB and exits. A fork that fails with
// ENOMEM and a child killed by SIGKILL (a fault below the floor that waited too long)
// are counted and tolerated. Prints a progress line every 5 s, and at the end
// "commitchurn done forks=N enomem=N killed=N"; exits 0.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec / 1e9;
}

static long forks, enomem, killed, other;

static void child(void) {
  size_t n = 16 << 20;
  char *m = malloc(n);
  if (!m) _exit(3);
  for (size_t i = 0; i < n; i += 4096) m[i] = 1;
  _exit(0);
}

// reap collects finished children (waiting for one if block) and returns how many.
static int reap(int block) {
  int n = 0, st;
  for (;;) {
    pid_t p = waitpid(-1, &st, block && n == 0 ? 0 : WNOHANG);
    if (p <= 0) return n;
    n++;
    if (WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL) killed++;
    else if (!(WIFEXITED(st) && WEXITSTATUS(st) == 0)) other++;
  }
}

int main(int argc, char **argv) {
  double secs = argc > 1 ? atof(argv[1]) : 60;
  double start = now(), next = start + 5;
  int inflight = 0;
  setvbuf(stdout, NULL, _IOLBF, 0);
  while (now() - start < secs) {
    inflight -= reap(0);
    if (inflight >= 4) {
      usleep(1000);
    } else {
      pid_t p = fork();
      if (p == 0) child();
      if (p < 0) {
        if (errno == ENOMEM) enomem++;
        else other++;
        usleep(10000);
      } else {
        forks++;
        inflight++;
      }
    }
    if (now() >= next) {
      next += 5;
      printf("commitchurn %.0f s: forks=%ld enomem=%ld killed=%ld inflight=%d\n", now() - start, forks, enomem, killed, inflight);
    }
  }
  while (inflight > 0) inflight -= reap(1);
  printf("commitchurn done forks=%ld enomem=%ld killed=%ld\n", forks, enomem, killed);
  return 0;
}
