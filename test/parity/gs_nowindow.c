// %gs forms the planner gives no window (a 4-byte instruction after a ret, with a
// branch target right behind it): the int3 fallback, which the debugger runs with
// the guest's %gs base.
#include "gs_util.h"

static struct gsblk blk;

// gs_nowin_load(off, skip): `mov %gs:(%rax),%rcx` with ret before and a target after.
unsigned long gs_nowin_load(unsigned long off, unsigned long skip);
// gs_nowin_store(off, val, skip): `mov %rcx,%gs:(%rax)`, same shape.
void gs_nowin_store(unsigned long off, unsigned long val, unsigned long skip);

__asm__(
    ".text\n"
    ".globl gs_nowin_load\n"
    "gs_nowin_load:\n"
    "  mov %rdi,%rax\n"
    "  xor %ecx,%ecx\n"
    "  test %rsi,%rsi\n"
    "  jnz 2f\n"
    "  jmp 1f\n"
    "  ret\n"
    "1: mov %gs:(%rax),%rcx\n"
    "2: mov %rcx,%rax\n"
    "  ret\n"
    ".globl gs_nowin_store\n"
    "gs_nowin_store:\n"
    "  mov %rdi,%rax\n"
    "  mov %rsi,%rcx\n"
    "  test %rdx,%rdx\n"
    "  jnz 4f\n"
    "  jmp 3f\n"
    "  ret\n"
    "3: mov %rcx,%gs:(%rax)\n"
    "4: ret\n");

int main(void) {
  gs_init(&blk, 555);
  CHECK_OK(gs_set(&blk));
  for (int i = 0; i < 2000; i++) {
    unsigned long v = gs_nowin_load(8, 0);
    if (v != 555) { CHECK(0, "load got %lu", v); break; }
    gs_nowin_store(16, 900 + i, 0);
    if (blk.b != 900 + (unsigned long)i) { CHECK(0, "store %lu", blk.b); break; }
    if (gs_nowin_load(8, 1) != 0) { CHECK(0, "skip path"); break; }
    if (i % 5 == 0) sched_yield();
  }
  PARITY_DONE();
}
