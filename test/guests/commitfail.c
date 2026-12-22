// The host's commit runs out (ADR 0074's forced test, run by sentryguest with
// -failstart-after or -failextent-after): only the guest fails, the Sentry stays up.
//   commitfail fork:  the stub of a new process cannot start: fork fails with ENOMEM.
//   commitfail fault: a child touches 64 MiB of new memory, whose memory-file
//                     extents cannot be created: the child is killed (SIGKILL).
// Prints "commitfail <mode> ok" and exits 0 when the guest sees that.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static char out[256];

static void say(const char *s) { write(1, s, strlen(s)); }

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
  if (strcmp(argv[1], "fault") == 0) {
    pid_t p = fork();
    if (p < 0) {
      say("commitfail fault: fork failed\n");
      return 1;
    }
    if (p == 0) {
      size_t n = 64 << 20;
      char *m = mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (m == MAP_FAILED) _exit(3);
      for (size_t i = 0; i < n; i += 4096) m[i] = 1;
      _exit(0); // (all of it committed: the forced failure did not happen)
    }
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
