// Data bytes living in executable memory must stay intact. Windows winstub
// (ADR 0086) treats 0x65 + a memory-operand-looking tail as a %gs instruction
// and writes ud2 over data like "ec\0", "e\0\0", "e.c", "en". Natively and
// under Linux runsc nothing rewrites guest code, so all variants pass there.
#define _GNU_SOURCE
#include <fcntl.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>

#include "parity.h"

// Strings with 'e' followed by the bytes that decode as a modrm/sib/disp. No
// absolute form (`e\x8b\x04\x25` + disp32 = mov %gs:disp32): ART reaches its
// Thread that way, and winstub rewrites it even after an unreached jump (ADR 0086
// amendment, clause 4), so data holding one is out of the rule's reach.
#define GS_STRINGS                                                         \
  "file.c\0en\0spec\0e\0\0ec\0value\0e.c\0see\0\0ee\0" "name\0e\0\0\0"     \
  "nec\0eec\0e\x05\0\0\0\0e\x25\0\0\0\0e\x04\x25\0\0\0\0encoding\0"        \
  "/etc/passwd\0release\0e\0e\0e\0\0\0\0e.c\0e.cc\0.text.e\0en_US.UTF-8\0" \
  "device\0e\x48\x8b\0\0e\x0f\0\0pe\0\0ce\0\0"

static const char want[] = GS_STRINGS;  // .rodata copy

// 1. Data inside the FDE-covered body of a function.
__asm__(
    ".text\n"
    ".globl gs_fn_inline\n"
    ".type gs_fn_inline,@function\n"
    "gs_fn_inline:\n"
    ".cfi_startproc\n"
    "  jmp 1f\n"
    ".globl gs_inline_data\n"
    "gs_inline_data:\n"
    "  .ascii \"file.c\\0en\\0spec\\0e\\0\\0ec\\0value\\0e.c\\0see\\0\\0ee\\0\"\n"
    "  .ascii \"name\\0e\\0\\0\\0\"\n"
    "  .ascii \"nec\\0eec\\0e\\005\\0\\0\\0\\0e\\045\\0\\0\\0\\0e\\004\\045\\0\\0\\0\\0encoding\\0\"\n"
    "  .ascii \"/etc/passwd\\0release\\0e\\0e\\0e\\0\\0\\0\\0e.c\\0e.cc\\0.text.e\\0en_US.UTF-8\\0\"\n"
    "  .ascii \"device\\0e\\110\\213\\0\\0e\\017\\0\\0pe\\0\\0ce\\0\\0\"\n"
    "  .byte 0\n"
    ".globl gs_inline_end\n"
    "gs_inline_end:\n"
    "1: ret\n"
    ".cfi_endproc\n"
    ".size gs_fn_inline,.-gs_fn_inline\n");

extern void gs_fn_inline(void);
extern const char gs_inline_data[], gs_inline_end[];

// 2. Data in an executable section next to a function (an array in "ax" memory:
// GCC refuses a const variable in a code section, so the bytes come from asm).
__asm__(
    ".section .text.gsdata,\"ax\",@progbits\n"
    ".globl gs_fn_section\n"
    ".type gs_fn_section,@function\n"
    "gs_fn_section:\n"
    ".cfi_startproc\n"
    "  ret\n"
    ".cfi_endproc\n"
    ".size gs_fn_section,.-gs_fn_section\n"
    ".globl gs_sec\n"
    "gs_sec:\n"
    "  .ascii \"file.c\\0en\\0spec\\0e\\0\\0ec\\0value\\0e.c\\0see\\0\\0ee\\0\"\n"
    "  .ascii \"name\\0e\\0\\0\\0\"\n"
    "  .ascii \"nec\\0eec\\0e\\005\\0\\0\\0\\0e\\045\\0\\0\\0\\0e\\004\\045\\0\\0\\0\\0encoding\\0\"\n"
    "  .ascii \"/etc/passwd\\0release\\0e\\0e\\0e\\0\\0\\0\\0e.c\\0e.cc\\0.text.e\\0en_US.UTF-8\\0\"\n"
    "  .ascii \"device\\0e\\110\\213\\0\\0e\\017\\0\\0pe\\0\\0ce\\0\\0\"\n"
    "  .byte 0\n"
    ".globl gs_sec_end\n"
    "gs_sec_end:\n"
    ".text\n");

extern void gs_fn_section(void);
extern const char gs_sec[], gs_sec_end[];

// 4. claude's two shapes (/bin/claude .text, inside a function): 4 bytes after
// `jmp *(%rsi,%rax,8)` and after `jmp rel8`, then the code the jumps go to. The
// asm sits in a C function body, so the function's FDE covers the bytes.
extern const char gs_cl1[], gs_cl2[];
static const char want_cl1[] = {0x65, 0x00, 0x00, 0x00, 0x4d, 0x01, 0xe8};
static const char want_cl2[] = {0x65, 0x01, 0x00, 0x00, 0x45, 0x0f, 0xb7, 0xd2};

__attribute__((noinline, noclone)) static long gs_fn_claude(long v) {
  register long r13 __asm__("r13") = v;
  register long r8 __asm__("r8") = 0;
  __asm__ volatile(
      "lea 9f(%%rip),%%rsi\n"
      "xor %%eax,%%eax\n"
      "jmp *(%%rsi,%%rax,8)\n"  // ff 24 c6
      ".globl gs_cl1\n"
      "gs_cl1: .byte 0x65,0x00,0x00,0x00\n"
      "1: add %%r13,%%r8\n"  // 4d 01 e8
      "jmp 2f\n"              // eb 04
      ".globl gs_cl2\n"
      "gs_cl2: .byte 0x65,0x01,0x00,0x00\n"
      "2: movzwl %%r10w,%%r10d\n"  // 45 0f b7 d2
      ".pushsection .data.rel.ro,\"aw\",@progbits\n"
      ".balign 8\n"
      "9: .quad 1b\n"
      ".popsection\n"
      : "+r"(r8)
      : "r"(r13)
      : "rax", "rsi", "r10", "cc", "memory");
  return r8;
}

// Diagnostics (printed only): whether the file has PT_GNU_EH_FRAME and which
// FDE, if any, covers each variant's bytes.
struct gs_eh_bases {
  void *tbase, *dbase, *func;
};
extern const void* _Unwind_Find_FDE(void* pc, struct gs_eh_bases* bases);

static int gs_hdr_cb(struct dl_phdr_info* info, size_t size, void* data) {
  (void)size;
  for (int i = 0; i < info->dlpi_phnum; i++) {
    if (info->dlpi_phdr[i].p_type == PT_GNU_EH_FRAME) *(int*)data = 1;
  }
  return 1;  // (the executable only)
}

static void gs_fde(const char* name, const void* p) {
  struct gs_eh_bases b = {0};
  const void* f = _Unwind_Find_FDE((void*)p, &b);
  printf("diag: %s %p: fde %s, function start %p\n", name, p, f ? "yes" : "no", b.func);
}

static void compare(const char* name, const char* got, const char* exp,
                    size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (got[i] != exp[i]) {
      printf("FAIL %s: offset %zu: want %02x got %02x\n", name, i,
             (unsigned char)exp[i], (unsigned char)got[i]);
      parity_failed = 1;
    }
  }
}

int main(void) {
  // Variant 1.
  gs_fn_inline();
  size_t n1 = (size_t)(gs_inline_end - gs_inline_data);
  CHECK(n1 == sizeof(want), "inline size %zu, want %zu", n1, sizeof(want));
  size_t m = n1 < sizeof(want) ? n1 : sizeof(want);
  compare("inline-in-fde", gs_inline_data, want, m);

  // Variant 2.
  gs_fn_section();
  size_t n2 = (size_t)(gs_sec_end - gs_sec);
  CHECK(n2 == sizeof(want), "section size %zu, want %zu", n2, sizeof(want));
  compare("section-text-gsdata", gs_sec, want, n2 < sizeof(want) ? n2 : sizeof(want));

  // Variant 3: file mapped PROT_READ|PROT_EXEC, a ret first, then data.
  const char* path = "/tmp/gs_data_bytes.bin";
  int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0755);
  CHECK(fd >= 0, "open");
  if (fd >= 0) {
    char page[4096];
    memset(page, 0x90, sizeof(page));
    page[0] = (char)0xc3;  // ret
    memcpy(page + 16, want, sizeof(want));
    CHECK(write(fd, page, sizeof(page)) == (ssize_t)sizeof(page), "write");
    void* p = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    CHECK(p != MAP_FAILED, "mmap");
    if (p != MAP_FAILED) {
      ((void (*)(void))p)();
      compare("file-mmap-exec", (const char*)p + 16, want, sizeof(want));
      munmap(p, 4096);
    }
    close(fd);
    unlink(path);
  }

  // Variant 4.
  CHECK(gs_fn_claude(42) == 42, "claude-shape code did not run as written");
  compare("claude-jmp-table", gs_cl1, want_cl1, sizeof(want_cl1));
  compare("claude-jmp-rel8", gs_cl2, want_cl2, sizeof(want_cl2));

  int hdr = 0;
  dl_iterate_phdr(gs_hdr_cb, &hdr);
  printf("diag: PT_GNU_EH_FRAME %d\n", hdr);
  gs_fde("inline-in-fde", gs_inline_data + 100);
  gs_fde("section-text-gsdata", gs_sec + 100);
  gs_fde("claude-jmp-table", gs_cl1);

  if (!parity_failed) printf("ok\n");
  PARITY_DONE();
}
