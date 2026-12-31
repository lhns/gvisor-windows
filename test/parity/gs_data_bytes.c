// Data bytes living in executable memory must stay intact. Windows winstub
// (ADR 0086) treats 0x65 + a memory-operand-looking tail as a %gs instruction
// and writes ud2 over data like "ec\0", "e\0\0", "e.c", "en". Natively and
// under Linux runsc nothing rewrites guest code, so all variants pass there.
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "parity.h"

// Strings with 'e' followed by the bytes that decode as a modrm/sib/disp.
#define GS_STRINGS                                                         \
  "file.c\0en\0spec\0e\0\0ec\0value\0e.c\0see\0\0ee\0" "name\0e\0\0\0"     \
  "nec\0eec\0e\x05\0\0\0\0e\x25\0\0\0\0e\x04\x25\0\0\0\0encoding\0"        \
  "/etc/passwd\0release\0e\0e\0e\0\0\0\0e.c\0e.cc\0.text.e\0en_US.UTF-8\0" \
  "device\0e\x8b\x04\x25\0\0\0\0e\x48\x8b\0\0e\x0f\0\0pe\0\0ce\0\0"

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
    "  .ascii \"device\\0e\\213\\004\\045\\0\\0\\0\\0e\\110\\213\\0\\0e\\017\\0\\0pe\\0\\0ce\\0\\0\"\n"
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
    "  .ascii \"device\\0e\\213\\004\\045\\0\\0\\0\\0e\\110\\213\\0\\0e\\017\\0\\0pe\\0\\0ce\\0\\0\"\n"
    "  .byte 0\n"
    ".globl gs_sec_end\n"
    "gs_sec_end:\n"
    ".text\n");

extern void gs_fn_section(void);
extern const char gs_sec[], gs_sec_end[];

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

  if (!parity_failed) printf("ok\n");
  PARITY_DONE();
}
