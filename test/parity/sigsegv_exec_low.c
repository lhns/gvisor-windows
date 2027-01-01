// A call to address 0 (or another unmapped low address) is an instruction fetch
// fault: SIGSEGV at once. Windows winstub took the execute fault at rip 0 for a lost
// %fs base (native mode, repairFS) and retried it 100,000 times before delivering
// the signal (~15 s per crash in Android's zygote crash loop).
#define _GNU_SOURCE
#include <signal.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "parity.h"

static double now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void crash_at(unsigned long target) {
  pid_t pid = fork();
  CHECK(pid >= 0, "fork");
  if (pid == 0) {
    void (*volatile f)(void) = (void (*)(void))target;
    f();
    _exit(0);
  }
  double t0 = now();
  int st = 0;
  CHECK(waitpid(pid, &st, 0) == pid, "waitpid");
  double dt = now() - t0;
  CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV, "call %#lx: status %#x, want SIGSEGV", target, st);
  CHECK(dt < 1.0, "call %#lx: SIGSEGV after %.2f s, want < 1 s", target, dt);
  printf("call %#lx: SIGSEGV after %.3f s\n", target, dt);
}

int main(void) {
  crash_at(0);
  crash_at(0x40);
  if (!parity_failed) printf("ok\n");
  PARITY_DONE();
}
