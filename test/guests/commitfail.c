// The host's commit runs out (ADR 0074's forced test, run by sentryguest with
// -failstart-after or -failextent-after): only the guest fails, the Sentry stays up.
//   commitfail fork:  the stub of a new process cannot start: fork fails with ENOMEM.
//   commitfail fault: a child touches 64 MiB of new memory, whose memory-file
//                     extents cannot be created: the child is killed (SIGKILL).
//   commitfail floorfork:  the commit floor is crossed after a warm-up fork
//                     (sentryguest -floor-after=2; with 1 it would be crossed while
//                     the guest itself loads): fork, vfork and execve fail with ENOMEM.
//   commitfail floorfault: the floor is crossed after the child started
//                     (-floor-after=2): its fault on new memory waits, then the
//                     child is killed (SIGKILL), not at once.
// Prints "commitfail <mode> ok" and exits 0 when the guest sees that.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char out[256];

static void say(const char *s) { write(1, s, strlen(s)); }

static double now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec / 1e9;
}

// enomem reports whether a call that returned r failed with ENOMEM.
static int enomem(const char *what, long r) {
  if (r >= 0) {
    snprintf(out, sizeof out, "commitfail floorfork: %s succeeded\n", what);
    say(out);
    return 0;
  }
  if (errno != ENOMEM) {
    snprintf(out, sizeof out, "commitfail floorfork: %s errno %d, want ENOMEM\n", what, errno);
    say(out);
    return 0;
  }
  return 1;
}

// child touches 64 MiB of new memory and exits 0 if all of it could be had.
static void child(void) {
  size_t n = 64 << 20;
  char *m = mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (m == MAP_FAILED) _exit(3);
  for (size_t i = 0; i < n; i += 4096) m[i] = 1;
  _exit(0);
}

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  memset(out, 1, sizeof out); // (touched before anything can fail)
  if (strcmp(argv[1], "fork") == 0) {
    pid_t p = fork();
    if (p == 0) _exit(0);
    if (p > 0) {
      waitpid(p, 0, 0);
      say("commitfail fork: fork succeeded\n");
      return 1;
    }
    if (errno != ENOMEM) {
      snprintf(out, sizeof out, "commitfail fork: errno %d, want ENOMEM\n", errno);
      say(out);
      return 1;
    }
    say("commitfail fork ok\n");
    return 0;
  }
  if (strcmp(argv[1], "floorfork") == 0) {
    pid_t p = fork(); // (the warm-up: the floor is crossed once it is let through)
    if (p == 0) _exit(0);
    if (p < 0) {
      say("commitfail floorfork: warm-up fork failed\n");
      return 1;
    }
    waitpid(p, 0, 0);
    p = fork();
    if (p == 0) _exit(0);
    if (p > 0) waitpid(p, 0, 0);
    if (!enomem("fork", p)) return 1;
    p = vfork();
    if (p == 0) _exit(0);
    if (p > 0) waitpid(p, 0, 0);
    if (!enomem("vfork", p)) return 1;
    char *args[] = {argv[0], "exec-succeeded", 0};
    if (!enomem("execve", execv(argv[0], args))) return 1;
    say("commitfail floorfork ok\n");
    return 0;
  }
  if (strcmp(argv[1], "floorfault") == 0) {
    double t0 = now();
    pid_t p = fork();
    if (p < 0) {
      say("commitfail floorfault: fork failed\n");
      return 1;
    }
    if (p == 0) child();
    int st = 0;
    if (waitpid(p, &st, 0) != p) {
      say("commitfail floorfault: waitpid failed\n");
      return 1;
    }
    double d = now() - t0;
    if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL) {
      snprintf(out, sizeof out, "commitfail floorfault: child status %#x, want killed by SIGKILL\n", st);
      say(out);
      return 1;
    }
    if (d < 5) { // (the fault waits 10 s for the floor before the kill)
      snprintf(out, sizeof out, "commitfail floorfault: killed after %.1f s, want a wait first\n", d);
      say(out);
      return 1;
    }
    snprintf(out, sizeof out, "commitfail floorfault ok (killed after %.1f s)\n", d);
    say(out);
    return 0;
  }
  if (strcmp(argv[1], "fault") == 0) {
    pid_t p = fork();
    if (p < 0) {
      say("commitfail fault: fork failed\n");
      return 1;
    }
    if (p == 0) child(); // (exits 0 if all of it was committed: the forced failure did not happen)
    int st = 0;
    if (waitpid(p, &st, 0) != p) {
      say("commitfail fault: waitpid failed\n");
      return 1;
    }
    if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL) {
      snprintf(out, sizeof out, "commitfail fault: child status %#x, want killed by SIGKILL\n", st);
      say(out);
      return 1;
    }
    say("commitfail fault ok\n");
    return 0;
  }
  return 2;
}
