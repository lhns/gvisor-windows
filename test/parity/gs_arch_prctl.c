// ARCH_SET_GS / ARCH_GET_GS round trip, per thread (ART's Thread::InitCpu sets
// the %gs base to the art::Thread* and checks %gs:self).
#include <pthread.h>

#include "gs_util.h"

static struct gsblk blks[3];
static pthread_barrier_t bar;
static int thread_bad[2];

static void *thr(void *arg) {
  long i = (long)arg;
  struct gsblk *b = &blks[i];
  gs_init(b, 100 + i);
  if (gs_set(b) != 0) { thread_bad[i - 1] = 1; return 0; }
  pthread_barrier_wait(&bar);
  for (int k = 0; k < 200; k++) {
    sched_yield();
    unsigned long got = 0;
    if (gs_get(&got) != 0 || got != (unsigned long)b || gs_self() != (unsigned long)b) {
      thread_bad[i - 1] = 1;
      break;
    }
  }
  return 0;
}

int main(void) {
  unsigned long got = 1;
  CHECK(gs_get(&got) == 0 && got == 0, "initial base %lx", got);
  gs_init(&blks[0], 7);
  CHECK(gs_set(&blks[0]) == 0, "ARCH_SET_GS");
  got = 0;
  CHECK(gs_get(&got) == 0 && got == (unsigned long)&blks[0], "get %lx want %p", got, (void *)&blks[0]);
  CHECK(gs_self() == (unsigned long)&blks[0], "%%gs:0");
  // Change it again.
  CHECK(gs_set(&blks[1]) == 0, "ARCH_SET_GS again");
  gs_init(&blks[1], 8);
  got = 0;
  CHECK(gs_get(&got) == 0 && got == (unsigned long)&blks[1], "get after change %lx", got);
  CHECK(gs_set(&blks[0]) == 0, "back");

  pthread_t t[2];
  pthread_barrier_init(&bar, 0, 3);
  pthread_create(&t[0], 0, thr, (void *)1);
  pthread_create(&t[1], 0, thr, (void *)2);
  pthread_barrier_wait(&bar);
  for (int k = 0; k < 200; k++) {
    sched_yield();
    CHECK(gs_self() == (unsigned long)&blks[0], "main %%gs:0 changed by a thread");
    if (parity_failed) break;
  }
  pthread_join(t[0], 0);
  pthread_join(t[1], 0);
  CHECK(!thread_bad[0], "thread 1 saw a wrong base");
  CHECK(!thread_bad[1], "thread 2 saw a wrong base");
  got = 0;
  CHECK(gs_get(&got) == 0 && got == (unsigned long)&blks[0], "main base after threads %lx", got);
  PARITY_DONE();
}
