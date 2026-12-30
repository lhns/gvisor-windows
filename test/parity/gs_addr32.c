// %gs and %fs accesses with an address-size prefix (0x67): the effective address is
// truncated to 32 bits, then the segment base is added (ART's Thread::InitCpu check is
// `65 67 4c 8b 30`, mov %gs:(%eax),%r14). Every form also checks that the access leaves
// EFLAGS alone (CF and ZF are set before it). The *_nowin forms sit after a ret and
// before a branch target, where the planner finds no window and the debugger runs them.
#include "gs_util.h"

static struct gsblk blk;

#define BAD 0xbadbadbadbadUL

// Each function returns the value or BAD if the flags changed (stores return 0 or 1).
unsigned long g32_load(unsigned long off);      // 65 67 4c 8b 30   mov %gs:(%eax),%r14
unsigned long g32_load_idx(unsigned long eax, unsigned long edx); // mov %gs:8(%eax,%edx,4),%r14
unsigned long g32_store(unsigned long off, unsigned long v);      // 65 67 48 89 08  mov %rcx,%gs:(%eax)
unsigned long g32_store32(unsigned long off, unsigned long v);    // 65 67 89 08     mov %ecx,%gs:(%eax)
unsigned long g32_nowin_load(unsigned long off, unsigned long skip);
unsigned long g32_nowin_store(unsigned long off, unsigned long v, unsigned long skip);
unsigned long f32_load(unsigned long off);      // 64 67 4c 8b 30   mov %fs:(%eax),%r14
unsigned long f32_load_d8(unsigned long off);   // 64 67 4c 8b 70 10 mov %fs:0x10(%eax),%r14
unsigned long f32_load_idx(unsigned long eax, unsigned long edx); // mov %fs:8(%eax,%edx,4),%r14

__asm__(
    ".text\n"
    ".globl g32_load\n"
    "g32_load:\n"
    "  push %r14\n"
    "  mov %rdi,%rax\n"
    "  xor %ecx,%ecx\n"
    "  stc\n"
    "  .byte 0x65,0x67,0x4c,0x8b,0x30\n"
    "  jnc 1f\n  jnz 1f\n"
    "  mov %r14,%rax\n  pop %r14\n  ret\n"
    "1: movabs $0xbadbadbadbad,%rax\n  pop %r14\n  ret\n"
    ".globl g32_load_idx\n"
    "g32_load_idx:\n"
    "  push %r14\n"
    "  mov %rdi,%rax\n"
    "  mov %rsi,%rdx\n"
    "  xor %ecx,%ecx\n"
    "  stc\n"
    "  .byte 0x65,0x67,0x4c,0x8b,0x74,0x90,0x08\n"
    "  jnc 1f\n  jnz 1f\n"
    "  mov %r14,%rax\n  pop %r14\n  ret\n"
    "1: movabs $0xbadbadbadbad,%rax\n  pop %r14\n  ret\n"
    ".globl g32_store\n"
    "g32_store:\n"
    "  mov %rdi,%rax\n"
    "  mov %rsi,%rcx\n"
    "  xor %edx,%edx\n"
    "  stc\n"
    "  .byte 0x65,0x67,0x48,0x89,0x08\n"
    "  jnc 1f\n  jnz 1f\n"
    "  xor %eax,%eax\n  ret\n"
    "1: mov $1,%eax\n  ret\n"
    ".globl g32_store32\n"
    "g32_store32:\n"
    "  mov %rdi,%rax\n"
    "  mov %rsi,%rcx\n"
    "  xor %edx,%edx\n"
    "  stc\n"
    "  .byte 0x65,0x67,0x89,0x08\n"
    "  jnc 1f\n  jnz 1f\n"
    "  xor %eax,%eax\n  ret\n"
    "1: mov $1,%eax\n  ret\n"
    ".globl g32_nowin_load\n"
    "g32_nowin_load:\n"
    "  mov %rdi,%rax\n"
    "  xor %r8d,%r8d\n"
    "  test %rsi,%rsi\n"
    "  jnz 2f\n"
    "  xor %ecx,%ecx\n"
    "  stc\n"
    "  jmp 1f\n"
    "  ret\n"
    "1: .byte 0x65,0x67,0x4c,0x8b,0x00\n"        // mov %gs:(%eax),%r8
    "  jnc 3f\n  jnz 3f\n"
    "2: mov %r8,%rax\n  ret\n"
    "3: movabs $0xbadbadbadbad,%rax\n  ret\n"
    ".globl g32_nowin_store\n"
    "g32_nowin_store:\n"
    "  mov %rdi,%rax\n"
    "  mov %rsi,%rcx\n"
    "  test %rdx,%rdx\n"
    "  jnz 5f\n"
    "  xor %edx,%edx\n"
    "  stc\n"
    "  jmp 4f\n"
    "  ret\n"
    "4: .byte 0x65,0x67,0x48,0x89,0x08\n"        // mov %rcx,%gs:(%eax)
    "  jnc 6f\n  jnz 6f\n"
    "5: xor %eax,%eax\n  ret\n"
    "6: mov $1,%eax\n  ret\n"
    ".globl f32_load\n"
    "f32_load:\n"
    "  push %r14\n"
    "  mov %rdi,%rax\n"
    "  xor %ecx,%ecx\n"
    "  stc\n"
    "  .byte 0x64,0x67,0x4c,0x8b,0x30\n"
    "  jnc 1f\n  jnz 1f\n"
    "  mov %r14,%rax\n  pop %r14\n  ret\n"
    "1: movabs $0xbadbadbadbad,%rax\n  pop %r14\n  ret\n"
    ".globl f32_load_d8\n"
    "f32_load_d8:\n"
    "  push %r14\n"
    "  mov %rdi,%rax\n"
    "  xor %ecx,%ecx\n"
    "  stc\n"
    "  .byte 0x64,0x67,0x4c,0x8b,0x70,0x10\n"
    "  jnc 1f\n  jnz 1f\n"
    "  mov %r14,%rax\n  pop %r14\n  ret\n"
    "1: movabs $0xbadbadbadbad,%rax\n  pop %r14\n  ret\n"
    ".globl f32_load_idx\n"
    "f32_load_idx:\n"
    "  push %r14\n"
    "  mov %rdi,%rax\n"
    "  mov %rsi,%rdx\n"
    "  xor %ecx,%ecx\n"
    "  stc\n"
    "  .byte 0x64,0x67,0x4c,0x8b,0x74,0x90,0x08\n"
    "  jnc 1f\n  jnz 1f\n"
    "  mov %r14,%rax\n  pop %r14\n  ret\n"
    "1: movabs $0xbadbadbadbad,%rax\n  pop %r14\n  ret\n");

int main(void) {
  gs_init(&blk, 555);
  CHECK_OK(gs_set(&blk));
  unsigned long tcb;
  __asm__ volatile("mov %%fs:0,%0" : "=r"(tcb));
  for (int i = 0; i < 300; i++) {
    unsigned long v;
    // The exact bytes of the ART check: the load at offset 8 (a), and at 0 (self).
    if ((v = g32_load(8)) != 555) { CHECK(0, "load a: %#lx", v); break; }
    if ((v = g32_load(0)) != (unsigned long)&blk) { CHECK(0, "load self: %#lx", v); break; }
    // The address is 32 bits: the upper half of rax does not count.
    if ((v = g32_load(0x100000008UL)) != 555) { CHECK(0, "load, wrapped: %#lx", v); break; }
    // disp8 and an index: 8 + 4 + 4*1 = 16 (b).
    blk.b = 777 + i;
    if ((v = g32_load_idx(4, 1)) != 777 + (unsigned long)i) { CHECK(0, "load idx: %#lx", v); break; }
    if ((v = g32_load_idx(0xffffffffUL + 5, 1)) != 777 + (unsigned long)i) { CHECK(0, "load idx, wrapped: %#lx", v); break; }
    // Stores.
    if (g32_store(16, 900 + i) != 0 || blk.b != 900 + (unsigned long)i) { CHECK(0, "store: %lu", blk.b); break; }
    blk.a = 0x1111111122222222UL;
    if (g32_store32(8, 0x33333333) != 0 || blk.a != 0x1111111133333333UL) { CHECK(0, "store32: %#lx", blk.a); break; }
    blk.a = 555;
    // The debugger's shape.
    if ((v = g32_nowin_load(8, 0)) != 555) { CHECK(0, "nowin load: %#lx", v); break; }
    if (g32_nowin_load(8, 1) != 0) { CHECK(0, "nowin skip"); break; }
    if (g32_nowin_store(16, 1500 + i, 0) != 0 || blk.b != 1500 + (unsigned long)i) { CHECK(0, "nowin store: %lu", blk.b); break; }
    // %fs: the thread pointer's TCB has its own address at 0 and 0x10.
    if ((v = f32_load(0)) != tcb) { CHECK(0, "fs load: %#lx want %#lx", v, tcb); break; }
    if ((v = f32_load(0x10)) != tcb) { CHECK(0, "fs load 0x10: %#lx", v); break; }
    if ((v = f32_load_d8(0)) != tcb) { CHECK(0, "fs load d8: %#lx", v); break; }
    if ((v = f32_load_d8(0x100000000UL)) != tcb) { CHECK(0, "fs load d8, wrapped: %#lx", v); break; }
    if ((v = f32_load_idx(0, 2)) != tcb) { CHECK(0, "fs load idx: %#lx", v); break; }
    if (i % 5 == 0) sched_yield();
  }
  PARITY_DONE();
}
