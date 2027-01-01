// A table of %gs trampolines as ART's boot.oat has them (16 bytes each:
// `jmp *%gs:off`, int3, 7 x 0xff): a linear decode that skips the undecodable
// `ff ff` one byte at a time reads the last 0xff with the next entry's `65 ff` as
// `jmp *-1(%rbp)` and never sees that entry's %gs jump. The zygote called such an
// unrewritten entry and jumped through the Windows TEB to 0. Second shape: libart's
// `mov %gs:0xd8,%rax` behind two bytes a linear decode takes as `67 f0` prefixes.
// The bytes are emitted with .byte so that the assembler cannot reshape them; the
// table has CFI so that no rule for code outside FDEs applies to it.
#include <stdint.h>
#include <sys/wait.h>

#include "gs_util.h"

#define NTRAMP 24
#define TRAMP_OFF(i) (0x490 + 8 * (i))
#define SELF_OFF 0xd8

static unsigned long slots[512] __attribute__((aligned(4096)));
static volatile long hits;

extern char gs_tramp_table[];
unsigned long gs_lockpfx(void);

__asm__(
    ".text\n"
    ".p2align 4, 0xcc\n"
    ".globl gs_tramp_table\n"
    "gs_tramp_table:\n"
    ".cfi_startproc\n"
    ".irp i, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23\n"
    "  .byte 0x65, 0xff, 0x24, 0x25\n"  // jmp *%gs:disp32
    "  .long 0x490 + 8 * \\i\n"
    "  .byte 0xcc, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff\n"
    ".endr\n"
    ".cfi_endproc\n"
    ".p2align 4, 0xcc\n"
    ".globl gs_lockpfx\n"
    "gs_lockpfx:\n"
    ".cfi_startproc\n"
    "  .byte 0xeb, 0x02\n"  // jmp 1f
    "  .byte 0x67, 0xf0\n"
    "1:\n"
    "  .byte 0x65, 0x48, 0x8b, 0x04, 0x25, 0xd8, 0x00, 0x00, 0x00\n"  // mov %gs:0xd8,%rax
    "  ret\n"
    ".cfi_endproc\n");

static long target(long x) {
  hits++;
  return 2 * x + 1;
}

// run_child runs one call in a child (a call through an unpatched entry crashes),
// 0 if it returned what it should.
static int run_child(int which) {
  pid_t p = fork();
  if (p < 0) return -1;
  if (p == 0) {
    if (gs_set(slots) != 0) _exit(3);
    if (which < 0) {
      for (int k = 0; k < 1000; k++)
        if (gs_lockpfx() != 0x5e1f5e1fUL) _exit(1);
      _exit(0);
    }
    long (*fn)(long) = (long (*)(long))(gs_tramp_table + 16 * which);
    for (int k = 0; k < 1000; k++) {
      long before = hits;
      if (fn(k) != 2 * k + 1 || hits != before + 1) _exit(1);
    }
    _exit(0);
  }
  int st;
  if (waitpid(p, &st, 0) != p) return -1;
  if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
  return WEXITSTATUS(st);
}

int main(void) {
  for (int i = 0; i < NTRAMP; i++) slots[TRAMP_OFF(i) / 8] = (unsigned long)target;
  slots[SELF_OFF / 8] = 0x5e1f5e1fUL;
  int which[] = {0, 1, 2, 11, 12, 22, NTRAMP - 1};
  for (unsigned i = 0; i < sizeof(which) / sizeof(which[0]); i++) {
    int r = run_child(which[i]);
    CHECK(r == 0, "trampoline %d (jmp *%%gs:%#x): child status %d", which[i], TRAMP_OFF(which[i]), r);
  }
  int r = run_child(-1);
  CHECK(r == 0, "mov %%gs:0xd8 behind 67 f0: child status %d", r);
  PARITY_DONE();
}
