// %gs: loads, stores, cmp, call and jmp through a fake Thread block, in a loop
// with sched_yield, in a signal handler and in a forked child.
#include <signal.h>
#include <sys/wait.h>

#include "gs_util.h"

static struct gsblk blk;
static long callee_calls;

static long callee(void) { callee_calls++; return 42; }

static int run_once(struct gsblk *b, long *calls) {
  b->a++;
  long want = gs_ops_want(b);
  unsigned wcnt = b->cnt + 1;
  long got = gs_ops();
  if (got != want || b->b != b->a + 1 || b->cnt != wcnt) return 1;
  long c0 = *calls;
  if (gs_call() != 42 || gs_tail() != 42 || *calls != c0 + 2) return 2;
  return 0;
}

static volatile int sig_rc = -1;
static void handler(int sig) { (void)sig; sig_rc = run_once(&blk, &callee_calls); }

int main(void) {
  gs_init(&blk, 1000);
  blk.fn = callee;
  CHECK_OK(gs_set(&blk));

  for (int i = 0; i < 3000; i++) {
    int rc = run_once(&blk, &callee_calls);
    if (rc) { CHECK(0, "iteration %d rc %d", i, rc); break; }
    if (i % 3 == 0) sched_yield();
  }

  signal(SIGUSR1, handler);
  raise(SIGUSR1);
  CHECK(sig_rc == 0, "handler rc %d", sig_rc);
  CHECK(gs_self() == (unsigned long)&blk, "base after handler");

  fflush(stdout);
  pid_t p = fork();
  if (p == 0) {
    int rc = gs_self() != (unsigned long)&blk;
    for (int i = 0; i < 500 && !rc; i++) rc = run_once(&blk, &callee_calls);
    _exit(rc ? 10 + rc : 0);
  }
  int st = 0;
  CHECK(waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0, "child status %x", st);
  PARITY_DONE();
}
