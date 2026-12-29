// Helpers for the gs_* cases: a fake Thread block (ART keeps its art::Thread* in
// the %gs base) and the %gs instruction forms ART's code uses, as global asm so
// the compiler cannot reshape them. Offsets: 0 self, 8 a, 16 b, 24 cnt (int),
// 32 fn, 40 fn2, 0x4e8 far.
#ifndef GS_UTIL_H
#define GS_UTIL_H

#define _GNU_SOURCE
#include <sched.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "parity.h"

#define ARCH_SET_GS 0x1001
#define ARCH_GET_GS 0x1004

struct gsblk {
  unsigned long self;  // 0
  unsigned long a;     // 8
  unsigned long b;     // 16
  unsigned int cnt;    // 24
  unsigned int pad;
  void *fn;            // 32
  void *fn2;           // 40
  char pad2[0x4e8 - 48];
  unsigned long far;   // 0x4e8
} __attribute__((aligned(4096)));

static long gs_set(void *p) { return syscall(SYS_arch_prctl, ARCH_SET_GS, p); }
static long gs_get(unsigned long *p) { return syscall(SYS_arch_prctl, ARCH_GET_GS, p); }

static void gs_init(struct gsblk *b, unsigned long seed) {
  b->self = (unsigned long)b;
  b->a = seed;
  b->b = 0;
  b->cnt = 0;
  b->far = seed * 3;
}

// gs_ops: load, store, cmp $0 and add to memory. Returns (a+1) + (cnt==0) + far,
// leaves b = a+1 and cnt+1.
long gs_ops(void);
// gs_call: `call *%gs:32` (8 bytes); gs_tail: `jmp *%gs:32`;
// gs_retpc: `call *%gs:40`, then label gs_retpc_after.
long gs_call(void);
long gs_tail(void);
void *gs_retpc(void);
extern char gs_retpc_after[];
// gs_self: `mov %gs:0,%rax`.
unsigned long gs_self(void);

__asm__(
    ".text\n"
    ".globl gs_ops\n"
    "gs_ops:\n"
    "  mov %gs:8,%rax\n"
    "  add $1,%rax\n"
    "  mov %rax,%gs:16\n"
    "  cmpl $0,%gs:24\n"
    "  sete %cl\n"
    "  movzbl %cl,%ecx\n"
    "  addl $1,%gs:24\n"
    "  mov %gs:0x4e8,%rdx\n"
    "  add %rcx,%rax\n"
    "  add %rdx,%rax\n"
    "  ret\n"
    ".globl gs_call\n"
    "gs_call:\n"
    "  sub $8,%rsp\n"
    "  call *%gs:32\n"
    "  add $8,%rsp\n"
    "  ret\n"
    ".globl gs_tail\n"
    "gs_tail:\n"
    "  jmp *%gs:32\n"
    ".globl gs_retpc\n"
    "gs_retpc:\n"
    "  sub $8,%rsp\n"
    "  call *%gs:40\n"
    ".globl gs_retpc_after\n"
    "gs_retpc_after:\n"
    "  add $8,%rsp\n"
    "  ret\n"
    ".globl gs_self\n"
    "gs_self:\n"
    "  mov %gs:0,%rax\n"
    "  ret\n");

static long gs_ops_want(struct gsblk *b) {
  return (long)(b->a + 1 + (b->cnt == 0) + b->far);
}

#endif
