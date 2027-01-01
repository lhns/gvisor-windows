// Data bytes living in executable memory must stay intact. Windows winstub
// (ADR 0086) treats 0x65 + a memory-operand-looking tail as a %gs instruction
// and writes ud2 over data like "ec\0", "e\0\0", "e.c", "en". Natively and
// under Linux runsc nothing rewrites guest code, so all variants pass there.
//
// Covered here: data the ELF file places outside its executable sections (ADR
// 0086 amendment, clause 1). Data inside an executable section (an array in
// "ax" memory, claude's bytes after an unreached jump) is still overwritten on
// Windows: the follow-up (clauses 2 and 4).
#define _GNU_SOURCE
#include <elf.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "parity.h"

// Strings with 'e' followed by the bytes that decode as a modrm/sib/disp (no
// absolute form mov %gs:disp32: that is how ART reads its Thread).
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

// 5. An ELF file mapped r-x whose executable segment holds, besides a one-byte
// .text (ret), the strings in a non-allocated section right after the ret (as the
// vDSO maps its .symtab and .strtab with its code), in an allocated read-only
// section, and in the next segment's bytes that share the last page (as .got
// does in many libraries).
enum {
  E_TEXT = 0x100,    // .text: ret
  E_NOTE = 0x101,    // .gsnote: non-allocated
  E_RO = 0x200,      // .gsro: allocated, not executable
  E_SHSTR = 0x300,   // .shstrtab
  E_SHDR = 0x380,    // 5 section headers
  E_SEGEND = 0x500,  // end of the r-x segment's file part
  E_TAIL = 0x600,    // the r-- segment: no section
};

static void gs_elf(char* b) {
  static const char shstr[] = "\0.text\0.gsnote\0.gsro\0.shstrtab";
  Elf64_Ehdr* h = (Elf64_Ehdr*)b;
  memcpy(h->e_ident, ELFMAG, SELFMAG);
  h->e_ident[EI_CLASS] = ELFCLASS64;
  h->e_ident[EI_DATA] = ELFDATA2LSB;
  h->e_ident[EI_VERSION] = EV_CURRENT;
  h->e_type = ET_DYN;
  h->e_machine = EM_X86_64;
  h->e_version = EV_CURRENT;
  h->e_entry = E_TEXT;
  h->e_phoff = sizeof(Elf64_Ehdr);
  h->e_shoff = E_SHDR;
  h->e_ehsize = sizeof(Elf64_Ehdr);
  h->e_phentsize = sizeof(Elf64_Phdr);
  h->e_phnum = 2;
  h->e_shentsize = sizeof(Elf64_Shdr);
  h->e_shnum = 5;
  h->e_shstrndx = 4;
  Elf64_Phdr* ph = (Elf64_Phdr*)(b + h->e_phoff);
  ph[0] = (Elf64_Phdr){.p_type = PT_LOAD, .p_flags = PF_R | PF_X, .p_offset = 0, .p_vaddr = 0,
                       .p_filesz = E_SEGEND, .p_memsz = E_SEGEND, .p_align = 0x1000};
  ph[1] = (Elf64_Phdr){.p_type = PT_LOAD, .p_flags = PF_R, .p_offset = E_TAIL, .p_vaddr = 0x1000 + E_TAIL,
                       .p_filesz = 0x200, .p_memsz = 0x200, .p_align = 0x1000};
  b[E_TEXT] = (char)0xc3;
  memcpy(b + E_NOTE, want, sizeof(want));
  memcpy(b + E_RO, want, sizeof(want));
  memcpy(b + E_TAIL, want, sizeof(want));
  memcpy(b + E_SHSTR, shstr, sizeof(shstr));
  Elf64_Shdr* sh = (Elf64_Shdr*)(b + E_SHDR);
  sh[1] = (Elf64_Shdr){.sh_name = 1, .sh_type = SHT_PROGBITS, .sh_flags = SHF_ALLOC | SHF_EXECINSTR,
                       .sh_addr = E_TEXT, .sh_offset = E_TEXT, .sh_size = 1, .sh_addralign = 1};
  sh[2] = (Elf64_Shdr){.sh_name = 7, .sh_type = SHT_PROGBITS, .sh_offset = E_NOTE,
                       .sh_size = sizeof(want), .sh_addralign = 1};
  sh[3] = (Elf64_Shdr){.sh_name = 15, .sh_type = SHT_PROGBITS, .sh_flags = SHF_ALLOC,
                       .sh_addr = E_RO, .sh_offset = E_RO, .sh_size = sizeof(want), .sh_addralign = 1};
  sh[4] = (Elf64_Shdr){.sh_name = 21, .sh_type = SHT_STRTAB, .sh_offset = E_SHSTR,
                       .sh_size = sizeof(shstr), .sh_addralign = 1};
}

int main(void) {
  _Static_assert(E_NOTE + sizeof(want) <= E_RO && E_RO + sizeof(want) <= E_SHSTR &&
                     E_SHDR + 5 * sizeof(Elf64_Shdr) <= E_SEGEND,
                 "layout");

  // Variant 1.
  gs_fn_inline();
  size_t n1 = (size_t)(gs_inline_end - gs_inline_data);
  CHECK(n1 == sizeof(want), "inline size %zu, want %zu", n1, sizeof(want));
  size_t m = n1 < sizeof(want) ? n1 : sizeof(want);
  compare("inline-in-fde", gs_inline_data, want, m);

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

  // Variant 5.
  const char* epath = "/tmp/gs_data_bytes.so";
  fd = open(epath, O_RDWR | O_CREAT | O_TRUNC, 0755);
  CHECK(fd >= 0, "open elf");
  if (fd >= 0) {
    static char elf[4096];
    gs_elf(elf);
    CHECK(write(fd, elf, sizeof(elf)) == (ssize_t)sizeof(elf), "write elf");
    char* p = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    CHECK(p != MAP_FAILED, "mmap elf");
    if (p != MAP_FAILED) {
      ((void (*)(void))(p + E_TEXT))();
      compare("elf-nonalloc-section", p + E_NOTE, want, sizeof(want));
      compare("elf-alloc-rodata-section", p + E_RO, want, sizeof(want));
      compare("elf-next-segment-page-tail", p + E_TAIL, want, sizeof(want));
      munmap(p, 4096);
    }
    close(fd);
    unlink(epath);
  }

  if (!parity_failed) printf("ok\n");
  PARITY_DONE();
}
