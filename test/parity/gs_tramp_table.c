// A table of %gs trampolines as ART's boot.oat has them (16 bytes each:
// `jmp *%gs:off`, int3, 7 x 0xff): a linear decode that skips the undecodable
// `ff ff` one byte at a time reads the last 0xff with the next entry's `65 ff` as
// `jmp *-1(%rbp)` and never sees that entry's %gs jump. The zygote called such an
// unrewritten entry and jumped through the Windows TEB to 0. Second shape: libart's
// `mov %gs:0xd8,%rax` behind two bytes a linear decode takes as `67 f0` prefixes.
// Third: a compiled method as an oat file lays it out (boot.oat InetAddressHolder.init):
// the previous method's jmp, 9 zero bytes of padding, the 4-byte OatQuickMethodHeader
// 03 9f 0f 00, then the 16-aligned code `mov %edx,0xc(%rsi); mov %gs:0x90,%rax` (the
// Thread's card table). A linear decode reads `0f 00 89 56 0c 65 48` (str, valid)
// across the method start and never sees the %gs load: the card mark wrote below
// 16 MiB. Only the oat file says where methods start (ADR 0086), so this shape is a
// file: a minimal oat (art android-15.0.0_r36, oat 254), mapped executable.
// The bytes are emitted with .byte so that the assembler cannot reshape them; the
// table has CFI so that no rule for code outside FDEs applies to it.
#include <fcntl.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/wait.h>

#include "gs_util.h"

#define NTRAMP 24
#define TRAMP_OFF(i) (0x490 + 8 * (i))
#define SELF_OFF 0xd8
#define CARD_OFF 0x90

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

// The oat file. Layout: ELF header, program headers, .dynsym/.dynstr/.hash/.dynamic
// and the section headers in the first page, oatdata at 0x1000 (OatHeader, then the
// CodeInfos), oatexec at 0x101000 (executable_offset 0x100000, so that the header
// bytes 03 9f 0f 00 are a valid code_info_offset). Two methods, no trampolines: code
// at exec+16 (19 bytes: 14 nops, jmp) and exec+48 (13 bytes: the method above); the
// text is 61 bytes and oatlastword = oatexec + 57. va == file offset.
#define OAT_DATA 0x1000
#define OAT_EXEC 0x101000
#define OAT_TEXT 61
#define OAT_SIZE (OAT_EXEC + OAT_TEXT)
#define M2_OFF 48

typedef unsigned long (*oat_fn)(long, void *, int);

static void put16(unsigned char *p, uint16_t v) { memcpy(p, &v, 2); }
static void put32(unsigned char *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(unsigned char *p, uint64_t v) { memcpy(p, &v, 8); }

// codeinfo writes the start of a CodeInfo: 7 varints (flags 0, code_size, 0 x 5) as
// nibbles LSB-first, then code_size in one extra byte (its nibble is 12).
static void codeinfo(unsigned char *p, unsigned size) {
  p[0] = 0xc0;
  p[3] = (size & 15) << 4;
  p[4] = size >> 4;
}

static void phdr(unsigned char *p, uint32_t type, uint32_t flags, uint64_t off, uint64_t sz) {
  put32(p, type);
  put32(p + 4, flags);
  put64(p + 8, off);
  put64(p + 16, off);  // va == offset
  put64(p + 32, sz);
  put64(p + 40, sz);
  put64(p + 48, 0x1000);
}

static void shdr(unsigned char *p, uint64_t flags, uint64_t off, uint64_t sz) {
  put32(p + 4, 1);  // SHT_PROGBITS
  put64(p + 8, flags);
  put64(p + 16, off);  // addr
  put64(p + 24, off);
  put64(p + 32, sz);
  put64(p + 48, 1);
}

// oat_method maps a minimal oat file and returns its second method, or NULL.
static oat_fn oat_method(void) {
  static unsigned char hdr[0x1000], oat[OAT_TEXT], oh[68], ci1[8], ci2[8];
  static const unsigned char m1[19] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
                                       0x90, 0x90, 0x90, 0x90,
                                       0xe9, 0x45, 0xff, 0xff, 0xff};  // the last jmp (never run)
  static const unsigned char m2[13] = {
      0x89, 0x56, 0x0c,                                      // mov %edx,0xc(%rsi)
      0x65, 0x48, 0x8b, 0x04, 0x25, 0x90, 0x00, 0x00, 0x00,  // mov %gs:0x90,%rax
      0xc3};
  static const char syms[] = "\0oatdata\0oatexec\0oatlastword";
  unsigned char *h = hdr;
  memcpy(h, "\x7f" "ELF\x02\x01\x01", 7);
  put16(h + 16, 3);      // ET_DYN
  put16(h + 18, 62);     // EM_X86_64
  put64(h + 32, 64);     // e_phoff
  put64(h + 40, 0x800);  // e_shoff
  put16(h + 52, 64);     // e_ehsize
  put16(h + 54, 56);     // e_phentsize
  put16(h + 56, 3);      // e_phnum
  put16(h + 58, 64);     // e_shentsize
  put16(h + 60, 3);      // e_shnum
  phdr(h + 64, 1, 4, 0, OAT_EXEC);              // PT_LOAD R: the rodata
  phdr(h + 64 + 56, 1, 5, OAT_EXEC, OAT_TEXT);  // PT_LOAD R E: oatexec
  phdr(h + 64 + 112, 2, 4, 0x400, 64);          // PT_DYNAMIC
  memcpy(h + 0x200, syms, sizeof syms);
  const uint64_t val[3] = {OAT_DATA, OAT_EXEC, OAT_EXEC + OAT_TEXT - 4};
  const uint32_t name[3] = {1, 9, 17};
  for (int i = 0; i < 3; i++) {
    unsigned char *e = h + 0x100 + 24 * (i + 1);
    put32(e, name[i]);
    put16(e + 6, 1);  // st_shndx
    put64(e + 8, val[i]);
  }
  put32(h + 0x300, 1);  // SysV hash: nbucket
  put32(h + 0x304, 4);  // nchain
  put32(h + 0x308, 1);  // bucket 0 -> symbol 1
  put32(h + 0x310, 2);  // chain 1 -> 2
  put32(h + 0x314, 3);  // chain 2 -> 3
  put64(h + 0x400, 6);  // DT_SYMTAB
  put64(h + 0x408, 0x100);
  put64(h + 0x410, 5);  // DT_STRTAB
  put64(h + 0x418, 0x200);
  put64(h + 0x420, 4);  // DT_HASH
  put64(h + 0x428, 0x300);
  shdr(h + 0x800 + 64, 2, OAT_DATA, OAT_EXEC - OAT_DATA);  // .rodata
  shdr(h + 0x800 + 128, 6, OAT_EXEC, OAT_TEXT);            // .text

  // The text: method 1 at exec+16 behind 12 zero bytes and its header; method 2 at
  // exec+48 behind 9 zero bytes and the header 03 9f 0f 00.
  memcpy(oat + 16, m1, sizeof m1);
  memcpy(oat + M2_OFF, m2, sizeof m2);
  put32(oat + 12, 0x000f9090);  // code_info_offset: the CodeInfo is at code - this
  put32(oat + M2_OFF - 4, 0x000f9f03);

  // The OatHeader: magic, version, isa x86_64, executable_offset.
  memcpy(oh, "oat\n254", 8);
  put32(oh + 12, 6);
  put32(oh + 32, OAT_EXEC - OAT_DATA);
  codeinfo(ci1, sizeof m1);
  codeinfo(ci2, sizeof m2);
  // oat-relative code of method 1 is 0x100010, of method 2 0x100030.
  long o1 = 0x100010 - 0x000f9090, o2 = 0x100030 - 0x000f9f03;

  char path[] = "/tmp/gs_oat_XXXXXX";
  int fd = mkstemp(path);
  if (fd < 0) return NULL;
  unlink(path);
  if (ftruncate(fd, OAT_SIZE) != 0 || pwrite(fd, hdr, sizeof hdr, 0) != (ssize_t)sizeof hdr ||
      pwrite(fd, oh, sizeof oh, OAT_DATA) != (ssize_t)sizeof oh ||
      pwrite(fd, ci1, sizeof ci1, OAT_DATA + o1) != (ssize_t)sizeof ci1 ||
      pwrite(fd, ci2, sizeof ci2, OAT_DATA + o2) != (ssize_t)sizeof ci2 ||
      pwrite(fd, oat, sizeof oat, OAT_EXEC) != (ssize_t)sizeof oat)
    return NULL;
  void *p = mmap(NULL, 0x1000, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, OAT_EXEC);
  if (p == MAP_FAILED) return NULL;
  return (oat_fn)((char *)p + M2_OFF);
}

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
    if (which == -2) {
      unsigned long (*m)(long, void *, int) = oat_method();
      if (m == NULL) _exit(2);
      int obj[4] = {0};
      for (int k = 0; k < 1000; k++)
        if (m(0, obj, k) != 0xcad7ab1eUL || obj[3] != k) _exit(1);
      _exit(0);
    }
    if (which == -1) {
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
  slots[CARD_OFF / 8] = 0xcad7ab1eUL;
  int which[] = {0, 1, 2, 11, 12, 22, NTRAMP - 1};
  for (unsigned i = 0; i < sizeof(which) / sizeof(which[0]); i++) {
    int r = run_child(which[i]);
    CHECK(r == 0, "trampoline %d (jmp *%%gs:%#x): child status %d", which[i], TRAMP_OFF(which[i]), r);
  }
  int r = run_child(-1);
  CHECK(r == 0, "mov %%gs:0xd8 behind 67 f0: child status %d", r);
  r = run_child(-2);
  CHECK(r == 0, "oat method entry (jmp, padding, header, mov %%gs:0x90) in an oat file: child status %d", r);
  PARITY_DONE();
}
