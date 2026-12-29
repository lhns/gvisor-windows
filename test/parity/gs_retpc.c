// The return PC of a `call *%gs:off` is the instruction after the call (ART's
// stack maps match exact return PCs).
#include "gs_util.h"

static struct gsblk blk;

static void *callee(void) { return __builtin_return_address(0); }

int main(void) {
  gs_init(&blk, 1);
  blk.fn2 = callee;
  CHECK_OK(gs_set(&blk));
  for (int i = 0; i < 1000; i++) {
    void *pc = gs_retpc();
    if (pc != (void *)gs_retpc_after) {
      CHECK(0, "return pc %p want %p", pc, (void *)gs_retpc_after);
      break;
    }
    if (i % 4 == 0) sched_yield();
  }
  PARITY_DONE();
}
