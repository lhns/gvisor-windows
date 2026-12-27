// Census loader (ADR 0079 milestone 2 gate, ADR 0080 second reference).
//
// Loads redroid 15's BPF ELF objects the way Android 15's loaders do, for a
// given reported kernel version, and prints one line per program, map and
// object: what was selected, whether the kernel accepted it, and the errno.
// Ported from the loaders the census fetched from the image (netbpfload's
// Loader.cpp for the tethering APEX objects, bpfloader's Loader.cpp for
// /system and /vendor; the image's netbpfload is the reference where they
// differ) and Connectivity's bpf_map_def.h (struct layouts). No libbpf: the
// objects use Android's own `maps` and `progs` sections.
//
// Differences from the loaders, all on purpose:
//   - nothing is pinned (no bpffs): "an existing pin" is an in-process
//     registry, so shared maps and `$variant` programs behave as with pins;
//   - a failure does not stop the object: every selected program is tried, so
//     two kernels can be compared line by line (the `obj` line says whether
//     Android would have failed, i.e. a critical object with a failure);
//   - no attach, no chmod/chown, no selinux, no self-test array;
//   - build type is fixed to the image's (userdebug); the arch is the host's.
//
// Usage: census [-d ELFDIR] VERSION     VERSION = 4.19.0 | 6.6.0 | native
// Output (stdout, sorted, then a summary line); diagnostics go to stderr.
// The ELF files are untrusted data: parsed with bounds checks, never run.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

#define CEN_LOADER_VER 46u  // "BpfLoader version 0x0002e" in the image (V)
#define CEN_LOG_SZ 0xfffff  // BPF_LOAD_LOG_SZ
#define CEN_MAXN 256
#define CEN_KV(a, b, c) (((unsigned)(a) << 24) | ((unsigned)(b) << 16) | (unsigned)(c))
#define CEN_UNSPEC_ATTACH BPF_CGROUP_INET_INGRESS  // BPF_ATTACH_TYPE_UNSPEC
#define CEN_BUILD_USERDEBUG 1

// Layouts of Connectivity's bpf_map_def.h (static-asserted there to 120 and 92).
struct cen_map_def {
  uint32_t type, key_size, value_size, max_entries, map_flags;
  uint32_t zero, gid, mode;
  uint32_t bl_min, bl_max, min_kver, max_kver;
  char selinux_context[32], pin_subdir[32];
  uint8_t shared, ignore;  // ignore: bit0 eng 1 user 2 userdebug 3 arm32 4 aarch64 5 x86_32 6 x86_64 7 riscv64
  uint8_t pad0[2];
  uint32_t uid;
};
struct cen_prog_def {
  uint32_t uid, gid, min_kver, max_kver;
  uint8_t optional, ignore;
  uint8_t pad0[2];
  uint32_t bl_min, bl_max;
  char selinux_context[32], pin_subdir[32];
};
_Static_assert(sizeof(struct cen_map_def) == 120, "map def");
_Static_assert(sizeof(struct cen_prog_def) == 92, "prog def");

#define IGN_ENG 0x01
#define IGN_USER 0x02
#define IGN_USERDEBUG 0x04
#define IGN_ARM32 0x08
#define IGN_AARCH64 0x10
#define IGN_X86_32 0x20
#define IGN_X86_64 0x40
#define IGN_RISCV64 0x80

struct cen_sectype {
  const char* prefix;
  const char* tname;
  int type, attach;
};
#define ST(p, t, a) {p, #t, BPF_PROG_TYPE_##t, a}
// netbpfload (APEX objects).
static const struct cen_sectype cen_net_types[] = {
    ST("bind4/", CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_BIND),
    ST("bind6/", CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_BIND),
    ST("cgroupskb/", CGROUP_SKB, CEN_UNSPEC_ATTACH),
    ST("cgroupsock/", CGROUP_SOCK, CEN_UNSPEC_ATTACH),
    ST("cgroupsockcreate/", CGROUP_SOCK, BPF_CGROUP_INET_SOCK_CREATE),
    ST("cgroupsockrelease/", CGROUP_SOCK, BPF_CGROUP_INET_SOCK_RELEASE),
    ST("connect4/", CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_CONNECT),
    ST("connect6/", CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_CONNECT),
    ST("egress/", CGROUP_SKB, BPF_CGROUP_INET_EGRESS),
    ST("getsockopt/", CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT),
    ST("ingress/", CGROUP_SKB, BPF_CGROUP_INET_INGRESS),
    ST("lwt_in/", LWT_IN, CEN_UNSPEC_ATTACH),
    ST("lwt_out/", LWT_OUT, CEN_UNSPEC_ATTACH),
    ST("lwt_seg6local/", LWT_SEG6LOCAL, CEN_UNSPEC_ATTACH),
    ST("lwt_xmit/", LWT_XMIT, CEN_UNSPEC_ATTACH),
    ST("postbind4/", CGROUP_SOCK, BPF_CGROUP_INET4_POST_BIND),
    ST("postbind6/", CGROUP_SOCK, BPF_CGROUP_INET6_POST_BIND),
    ST("recvmsg4/", CGROUP_SOCK_ADDR, BPF_CGROUP_UDP4_RECVMSG),
    ST("recvmsg6/", CGROUP_SOCK_ADDR, BPF_CGROUP_UDP6_RECVMSG),
    ST("schedact/", SCHED_ACT, CEN_UNSPEC_ATTACH),
    ST("schedcls/", SCHED_CLS, CEN_UNSPEC_ATTACH),
    ST("sendmsg4/", CGROUP_SOCK_ADDR, BPF_CGROUP_UDP4_SENDMSG),
    ST("sendmsg6/", CGROUP_SOCK_ADDR, BPF_CGROUP_UDP6_SENDMSG),
    ST("setsockopt/", CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT),
    ST("skfilter/", SOCKET_FILTER, CEN_UNSPEC_ATTACH),
    ST("sockops/", SOCK_OPS, BPF_CGROUP_SOCK_OPS),
    ST("sysctl", CGROUP_SYSCTL, BPF_CGROUP_SYSCTL),
    ST("xdp/", XDP, CEN_UNSPEC_ATTACH),
    {0},
};
// bpfloader (/system, /vendor); "fuse/" is added in cen_sectype_of.
static const struct cen_sectype cen_plat_types[] = {
    ST("kprobe/", KPROBE, CEN_UNSPEC_ATTACH),
    ST("kretprobe/", KPROBE, CEN_UNSPEC_ATTACH),
    ST("perf_event/", PERF_EVENT, CEN_UNSPEC_ATTACH),
    ST("skfilter/", SOCKET_FILTER, CEN_UNSPEC_ATTACH),
    ST("tracepoint/", TRACEPOINT, CEN_UNSPEC_ATTACH),
    ST("uprobe/", KPROBE, CEN_UNSPEC_ATTACH),
    ST("uretprobe/", KPROBE, CEN_UNSPEC_ATTACH),
    {0},
};

struct census_result {
  int progs_set;     // selected by version and filters: ok + fail + notype
  int progs_ok, progs_fail, progs_notype, progs_reuse, progs_skip;
  int progs_fail_ebadf;  // programs whose map was skipped by version (fd -1)
  int maps_set;      // selected: ok + fail + reuse + mismatch
  int maps_ok, maps_fail, maps_reuse, maps_skip;
  int objs_fail_critical;
  int first_fail_errno;
  char first_fail_name[160];
};

// ---- state of one run ----
static struct {
  unsigned kvers;
  struct census_result* res;
  char* lines[4096];
  int nlines;
  char* pins[1024];  // the in-process "bpffs": pin path of programs and shared maps
  int pinfd[1024];   // map fd, or -1 for programs
  int npins;
} cen;

static int cen_atleast(unsigned a, unsigned b, unsigned c) { return cen.kvers >= CEN_KV(a, b, c); }

static const char* cen_ename(int e) {
  static char buf[32];
  switch (e) {
    case 0: return "0";
    case EPERM: return "EPERM";
    case ENOENT: return "ENOENT";
    case EBADF: return "EBADF";
    case ENOMEM: return "ENOMEM";
    case EACCES: return "EACCES";
    case EFAULT: return "EFAULT";
    case EBUSY: return "EBUSY";
    case EEXIST: return "EEXIST";
    case ENOTDIR: return "ENOTDIR";
    case EINVAL: return "EINVAL";
    case E2BIG: return "E2BIG";
    case ENOSPC: return "ENOSPC";
    case ERANGE: return "ERANGE";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    case ENOTUNIQ: return "ENOTUNIQ";
    case 524: return "ENOTSUPP";
  }
  snprintf(buf, sizeof buf, "E%d", e);
  return buf;
}

static const char* cen_mapname(unsigned t) {
  static char buf[24];
  switch (t) {
    case BPF_MAP_TYPE_HASH: return "HASH";
    case BPF_MAP_TYPE_ARRAY: return "ARRAY";
    case BPF_MAP_TYPE_PERCPU_HASH: return "PERCPU_HASH";
    case BPF_MAP_TYPE_PERCPU_ARRAY: return "PERCPU_ARRAY";
    case BPF_MAP_TYPE_DEVMAP: return "DEVMAP";
    case BPF_MAP_TYPE_DEVMAP_HASH: return "DEVMAP_HASH";
    case BPF_MAP_TYPE_RINGBUF: return "RINGBUF";
  }
  snprintf(buf, sizeof buf, "TYPE%u", t);
  return buf;
}

static void cen_line(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
static void cen_line(const char* fmt, ...) {
  char buf[512];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof buf, fmt, ap);
  va_end(ap);
  if (cen.nlines < (int)(sizeof cen.lines / sizeof cen.lines[0])) cen.lines[cen.nlines++] = strdup(buf);
}

static long cen_bpf(int cmd, union bpf_attr* a) { return syscall(__NR_bpf, cmd, a, sizeof(*a)); }

static void cen_strlcpy(char* d, const char* s, size_t n) {
  size_t l = strlen(s);
  if (l >= n) l = n - 1;
  memcpy(d, s, l);
  d[l] = 0;
}

// ---- ELF (bounds-checked; the file is untrusted) ----
struct cen_elf {
  unsigned char* d;
  size_t n;
  Elf64_Shdr* sh;
  int nsec;
  Elf64_Sym* sym;
  int nsym;
  const char *shstr, *symstr;
  size_t shstrsz, symstrsz;
};

static const unsigned char* cen_secdata(const struct cen_elf* e, int i, size_t* len) {
  if (i < 0 || i >= e->nsec || e->sh[i].sh_type == SHT_NOBITS) return NULL;
  const Elf64_Shdr* s = &e->sh[i];
  if (s->sh_offset > e->n || s->sh_size > e->n - s->sh_offset) return NULL;
  *len = s->sh_size;
  return e->d + s->sh_offset;
}

static const char* cen_secname(const struct cen_elf* e, int i) {
  size_t o = e->sh[i].sh_name;
  if (o >= e->shstrsz || !memchr(e->shstr + o, 0, e->shstrsz - o)) return "";
  return e->shstr + o;
}

static const char* cen_symname(const struct cen_elf* e, int i) {
  size_t o = e->sym[i].st_name;
  if (o >= e->symstrsz || !memchr(e->symstr + o, 0, e->symstrsz - o)) return "";
  return e->symstr + o;
}

static int cen_secidx(const struct cen_elf* e, const char* name) {
  for (int i = 0; i < e->nsec; i++)
    if (!strcmp(cen_secname(e, i), name)) return i;
  return -1;
}

static void cen_elf_free(struct cen_elf* e) {
  free(e->d);
  free(e->sh);
  free(e->sym);
  memset(e, 0, sizeof *e);
}

static int cen_elf_open(struct cen_elf* e, const char* path) {
  memset(e, 0, sizeof *e);
  FILE* f = fopen(path, "rb");
  if (!f) return -1;
  fseek(f, 0, SEEK_END);
  long n = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (n < (long)sizeof(Elf64_Ehdr) || n > (64 << 20) || !(e->d = malloc(n)) || fread(e->d, 1, n, f) != (size_t)n) {
    fclose(f);
    cen_elf_free(e);
    return -1;
  }
  fclose(f);
  e->n = n;
  Elf64_Ehdr eh;
  memcpy(&eh, e->d, sizeof eh);
  if (memcmp(eh.e_ident, ELFMAG, SELFMAG) || eh.e_ident[EI_CLASS] != ELFCLASS64 ||
      eh.e_ident[EI_DATA] != ELFDATA2LSB || eh.e_shentsize != sizeof(Elf64_Shdr) || eh.e_shnum == 0 ||
      eh.e_shoff > e->n || (size_t)eh.e_shnum * sizeof(Elf64_Shdr) > e->n - eh.e_shoff ||
      eh.e_shstrndx >= eh.e_shnum)
    goto bad;
  e->nsec = eh.e_shnum;
  e->sh = malloc(e->nsec * sizeof(Elf64_Shdr));
  if (!e->sh) goto bad;
  memcpy(e->sh, e->d + eh.e_shoff, e->nsec * sizeof(Elf64_Shdr));
  size_t len;
  const unsigned char* p = cen_secdata(e, eh.e_shstrndx, &len);
  if (!p) goto bad;
  e->shstr = (const char*)p;
  e->shstrsz = len;
  for (int i = 0; i < e->nsec; i++) {  // readSectionByType(SHT_SYMTAB): the first one
    if (e->sh[i].sh_type != SHT_SYMTAB) continue;
    const unsigned char* sp = cen_secdata(e, i, &len);
    size_t sl;
    const unsigned char* st = cen_secdata(e, e->sh[i].sh_link, &sl);
    if (!sp || !st) goto bad;
    e->nsym = len / sizeof(Elf64_Sym);
    e->sym = malloc((e->nsym + 1) * sizeof(Elf64_Sym));
    if (!e->sym) goto bad;
    memcpy(e->sym, sp, e->nsym * sizeof(Elf64_Sym));
    e->symstr = (const char*)st;
    e->symstrsz = sl;
    break;
  }
  return 0;
bad:
  cen_elf_free(e);
  return -1;
}

// Symbols of section `sec` (and of type `stype` unless -1), ordered by value
// like the loaders' sorted symtab. Returns the count, -1 if there is no symtab.
static const Elf64_Sym* cen_sort_base;
static int cen_symcmp(const void* a, const void* b) {
  const Elf64_Sym *x = &cen_sort_base[*(const int*)a], *y = &cen_sort_base[*(const int*)b];
  if (x->st_value != y->st_value) return x->st_value < y->st_value ? -1 : 1;
  return *(const int*)a - *(const int*)b;
}
static int cen_syms_of(const struct cen_elf* e, int sec, int stype, int* out, int cap) {
  if (!e->sym) return -1;
  int* idx = malloc((e->nsym + 1) * sizeof(int));
  if (!idx) return -1;
  for (int i = 0; i < e->nsym; i++) idx[i] = i;
  cen_sort_base = e->sym;
  qsort(idx, e->nsym, sizeof(int), cen_symcmp);
  int n = 0;
  for (int i = 0; i < e->nsym && n < cap; i++) {
    const Elf64_Sym* s = &e->sym[idx[i]];
    if (stype >= 0 && ELF64_ST_TYPE(s->st_info) != stype) continue;
    if (s->st_shndx == sec) out[n++] = idx[i];
  }
  free(idx);
  return n;
}

static uint32_t cen_sec_u32(const struct cen_elf* e, const char* name, uint32_t def) {
  size_t len;
  const unsigned char* p = cen_secdata(e, cen_secidx(e, name), &len);
  if (!p || len < 4) return def;
  uint32_t v;
  memcpy(&v, p, 4);
  return v;
}

// ---- host properties the loaders test ----
static int cen_host_x86(void) {
#if defined(__x86_64__) || defined(__i386__)
  return 1;
#else
  return 0;
#endif
}
static int cen_host_arm(void) {
#if defined(__aarch64__) || defined(__arm__)
  return 1;
#else
  return 0;
#endif
}
static int cen_host_riscv(void) {
#if defined(__riscv)
  return 1;
#else
  return 0;
#endif
}

// ignore_on_* of a def: the build type of the image and the host's arch (64-bit kernel).
static const char* cen_ignored(uint8_t ign) {
  if (CEN_BUILD_USERDEBUG && (ign & IGN_USERDEBUG)) return "build";
  if ((cen_host_arm() && (ign & IGN_AARCH64)) || (cen_host_x86() && (ign & IGN_X86_64)) ||
      (cen_host_riscv() && (ign & IGN_RISCV64)))
    return "arch";
  return NULL;
}

static int cen_page_size(void) { return (int)sysconf(_SC_PAGESIZE); }

// ---- pins ----
static int cen_pin_find(const char* path) {
  for (int i = 0; i < cen.npins; i++)
    if (!strcmp(cen.pins[i], path)) return i;
  return -1;
}
static void cen_pin_add(const char* path, int fd) {
  if (cen.npins < (int)(sizeof cen.pins / sizeof cen.pins[0])) {
    cen.pins[cen.npins] = strdup(path);
    cen.pinfd[cen.npins++] = fd;
  }
}

static int cen_known_subdir(const char* s) {
  static const char* ok[] = {"", "tethering/", "net_private/", "net_shared/", "netd_readonly/", "netd_shared/"};
  for (unsigned i = 0; i < sizeof ok / sizeof ok[0]; i++)
    if (!strncmp(s, ok[i], 32)) return 1;
  return 0;
}

// pathToObjName: basename without ".o" and without an "@suffix".
static void cen_objname(const char* path, char* out, size_t n) {
  const char* b = strrchr(path, '/');
  b = b ? b + 1 : path;
  cen_strlcpy(out, b, n);
  char* dot = strrchr(out, '.');
  if (dot) *dot = 0;
  char* at = strrchr(out, '@');
  if (at) *at = 0;
}

// ---- one object ----
struct cen_cs {
  char old[128], name[128];  // section name, and with '/' -> '_'
  int type, attach, notype;
  const char* tname;
  unsigned char* data;
  size_t len;
  unsigned char* rel;
  size_t rellen;
  struct cen_prog_def pd;
  int has_pd;
};

static int cen_fuse_type(void) {
  int t = 0;
  FILE* f = fopen("/sys/fs/fuse/bpf_prog_type_fuse", "r");
  if (f) {
    if (fscanf(f, "%d", &t) != 1) t = 0;
    fclose(f);
  }
  return t;
}

static const struct cen_sectype* cen_sectype_of(const char* name, int platform) {
  for (const struct cen_sectype* t = platform ? cen_plat_types : cen_net_types; t->prefix; t++)
    if (!strncmp(name, t->prefix, strlen(t->prefix))) return t;
  return NULL;
}

// readCodeSections. Returns the count, or -1 (the loaders fail the object).
static int cen_read_code(const struct cen_elf* e, int platform, size_t prog_def_size, struct cen_cs* cs, int cap) {
  int pi = cen_secidx(e, "progs");
  size_t plen = 0;
  const unsigned char* pd = cen_secdata(e, pi, &plen);
  if (!pd || prog_def_size == 0 || plen % prog_def_size) return -1;
  int npd = plen / prog_def_size;
  int pnames[CEN_MAXN];
  int np = cen_syms_of(e, pi, -1, pnames, CEN_MAXN);
  if (npd && np < 0) return -1;
  int n = 0;
  for (int i = 0; i < e->nsec; i++) {
    const char* name = cen_secname(e, i);
    const struct cen_sectype* t = cen_sectype_of(name, platform);
    struct cen_cs c;
    memset(&c, 0, sizeof c);
    if (t) {
      c.type = t->type;
      c.attach = t->attach;
      c.tname = t->tname;
    } else if (platform && !strncmp(name, "fuse/", 5)) {  // type from the Android-kernel-only sysfs file
      c.type = cen_fuse_type();
      c.tname = "FUSE";
      c.notype = c.type == 0;
    } else {
      continue;
    }
    size_t dl = 0;
    const unsigned char* sd = cen_secdata(e, i, &dl);
    if (!sd || dl == 0) continue;  // the loaders only keep non-empty sections
    if (strlen(name) >= sizeof c.old || n >= cap) return -1;
    strcpy(c.old, name);
    strcpy(c.name, name);
    for (char* p = c.name; *p; p++)
      if (*p == '/') *p = '_';
    c.data = malloc(dl);
    if (!c.data) return -1;
    memcpy(c.data, sd, dl);
    c.len = dl;
    int fn[CEN_MAXN];
    int nf = cen_syms_of(e, i, STT_FUNC, fn, CEN_MAXN);
    if (nf <= 0) {  // as the loaders: no function symbol ends the scan
      free(c.data);
      return n;
    }
    char want[200];
    snprintf(want, sizeof want, "%s_def", cen_symname(e, fn[0]));
    for (int k = 0; k < np && k < npd; k++) {
      if (strcmp(cen_symname(e, pnames[k]), want)) continue;
      memset(&c.pd, 0, sizeof c.pd);
      c.pd.bl_max = 0x10000;
      memcpy(&c.pd, pd + (size_t)k * prog_def_size,
             prog_def_size < sizeof c.pd ? prog_def_size : sizeof c.pd);
      c.has_pd = 1;
      break;
    }
    if (i + 1 < e->nsec) {
      char relname[200];
      snprintf(relname, sizeof relname, ".rel%s", name);
      size_t rl = 0;
      const unsigned char* rd = cen_secdata(e, i + 1, &rl);
      if (rd && !strcmp(cen_secname(e, i + 1), relname)) {
        c.rel = malloc(rl + 1);
        if (!c.rel) return -1;
        memcpy(c.rel, rd, rl);
        c.rellen = rl;
      }
    }
    cs[n++] = c;
  }
  return n;
}

static int cen_map_matches(int fd, const struct cen_map_def* md, unsigned type) {
  if (!cen_atleast(4, 14, 0)) return 1;
  struct bpf_map_info mi;
  memset(&mi, 0xff, sizeof mi);  // a failed query mismatches, as -1 does for Android
  union bpf_attr a;
  memset(&a, 0, sizeof a);
  a.info.bpf_fd = fd;
  a.info.info_len = sizeof mi;
  a.info.info = (uintptr_t)&mi;
  if (cen_bpf(BPF_OBJ_GET_INFO_BY_FD, &a)) memset(&mi, 0xff, sizeof mi);
  unsigned flags = md->map_flags, max = md->max_entries;
  if (type == BPF_MAP_TYPE_DEVMAP || type == BPF_MAP_TYPE_DEVMAP_HASH) flags |= BPF_F_RDONLY_PROG;
  if (type == BPF_MAP_TYPE_RINGBUF && max < (unsigned)cen_page_size()) max = cen_page_size();
  return (int)mi.type == (int)type && (int)mi.key_size == (int)md->key_size &&
         (int)mi.value_size == (int)md->value_size && (int)mi.max_entries == (int)max &&
         (int)mi.map_flags == (int)flags;
}

static void cen_map_line(const char* rel, const char* name, unsigned type, const char* verdict, int err) {
  cen_line("map %s %s type=%s verdict=%s errno=%s", rel, name, cen_mapname(type), verdict, cen_ename(err));
}

// createMaps. mfd[i] is the fd of map i or -1. Returns 0, or -1 if the maps section is unreadable.
static int cen_create_maps(const struct cen_elf* e, const char* rel, int platform, const char* prefix,
                           size_t map_def_size, unsigned bl_ver, int* mfd, int* nmaps, int* failed) {
  int mi = cen_secidx(e, "maps");
  *nmaps = 0;
  if (mi < 0) return 0;  // no maps to read
  size_t mlen = 0;
  const unsigned char* md = cen_secdata(e, mi, &mlen);
  if (!md || map_def_size == 0 || mlen % map_def_size) return -1;
  int count = mlen / map_def_size;
  int names[CEN_MAXN];
  int nn = cen_syms_of(e, mi, -1, names, CEN_MAXN);
  if (nn < 0) return -1;
  char obj[128];
  cen_objname(rel, obj, sizeof obj);
  for (int i = 0; i < nn; i++) {
    const char* mname = cen_symname(e, names[i]);
    struct cen_map_def d;
    memset(&d, 0, sizeof d);
    d.bl_max = 0x10000;
    d.max_kver = 0xffffffffu;
    if (i < count) memcpy(&d, md + (size_t)i * map_def_size, map_def_size < sizeof d ? map_def_size : sizeof d);
    mfd[i] = -1;
    *nmaps = i + 1;
    if (i >= count || d.zero != 0) {  // the loader abort()s on zero != 0
      cen_map_line(rel, mname, d.type, "fail", EINVAL);
      cen.res->maps_set++, cen.res->maps_fail++, (*failed)++;
      continue;
    }
    const char* why = NULL;
    if (!platform && bl_ver < d.bl_min) why = "loader";
    else if (!platform && bl_ver >= d.bl_max) why = "loader";
    else if (cen.kvers < d.min_kver || cen.kvers >= d.max_kver) why = "kver";
    else if (!platform) why = cen_ignored(d.ignore);
    if (why) {
      char v[24];
      snprintf(v, sizeof v, "skip:%s", why);
      cen_map_line(rel, mname, d.type, v, 0);
      cen.res->maps_skip++;
      continue;
    }
    unsigned type = d.type;
    if (type == BPF_MAP_TYPE_DEVMAP && !cen_atleast(4, 14, 0)) type = BPF_MAP_TYPE_ARRAY;
    if (type == BPF_MAP_TYPE_DEVMAP_HASH && !cen_atleast(5, 4, 0)) type = BPF_MAP_TYPE_HASH;  // as the loader
    unsigned max = d.max_entries;
    if (type == BPF_MAP_TYPE_RINGBUF && max < (unsigned)cen_page_size()) max = cen_page_size();

    const char* sub = platform ? "" : (d.pin_subdir[0] ? d.pin_subdir : prefix);
    if (!platform && !cen_known_subdir(d.pin_subdir)) {
      cen_map_line(rel, mname, d.type, "fail", ENOTDIR);
      cen.res->maps_set++, cen.res->maps_fail++, (*failed)++;
      continue;
    }
    char pin[512];
    snprintf(pin, sizeof pin, "%smap_%s_%s", sub, d.shared ? "" : obj, mname);
    int pidx = cen_pin_find(pin), fd, err = 0, reuse = 0;
    if (pidx >= 0) {
      fd = cen.pinfd[pidx];
      reuse = 1;
    } else {
      union bpf_attr a;
      memset(&a, 0, sizeof a);
      a.map_type = type;
      a.key_size = d.key_size;
      a.value_size = d.value_size;
      a.max_entries = max;
      a.map_flags = d.map_flags;
      if (cen_atleast(4, 15, 0)) cen_strlcpy(a.map_name, mname, sizeof a.map_name);
      fd = (int)cen_bpf(BPF_MAP_CREATE, &a);
      err = fd < 0 ? errno : 0;
    }
    cen.res->maps_set++;
    if (fd < 0) {
      cen_map_line(rel, mname, d.type, "fail", err);
      cen.res->maps_fail++, (*failed)++;
      continue;
    }
    if (!cen_map_matches(fd, &d, type)) {
      cen_map_line(rel, mname, d.type, "mismatch", ENOTUNIQ);
      cen.res->maps_fail++, (*failed)++;
      if (!reuse) close(fd);
      continue;
    }
    if (reuse) {
      cen.res->maps_reuse++;
    } else {
      cen.res->maps_ok++;
      cen_pin_add(pin, fd);  // maps stay open for the run: later objects may share them
    }
    cen_map_line(rel, mname, d.type, reuse ? "reuse" : "ok", 0);
    mfd[i] = fd;
  }
  return 0;
}

// applyMapRelo: point every relocated ld_imm64 at its map's fd (-1 if the map was skipped).
static void cen_apply_relo(const struct cen_elf* e, int mi, struct cen_cs* cs, int ncs, const int* mfd, int nmaps) {
  int names[CEN_MAXN];
  int nn = mi < 0 ? 0 : cen_syms_of(e, mi, -1, names, CEN_MAXN);
  if (nn < 0 || nn > nmaps) return;
  for (int k = 0; k < ncs; k++) {
    for (size_t o = 0; o + sizeof(Elf64_Rel) <= cs[k].rellen; o += sizeof(Elf64_Rel)) {
      Elf64_Rel r;
      memcpy(&r, cs[k].rel + o, sizeof r);
      size_t sym = ELF64_R_SYM(r.r_info);
      if (sym >= (size_t)e->nsym) return;
      const char* sname = cen_symname(e, sym);
      for (int j = 0; j < nn; j++) {
        if (strcmp(cen_symname(e, names[j]), sname)) continue;
        size_t idx = r.r_offset / sizeof(struct bpf_insn);
        if ((idx + 1) * sizeof(struct bpf_insn) > cs[k].len) break;
        struct bpf_insn in;
        memcpy(&in, cs[k].data + idx * sizeof in, sizeof in);
        if (in.code == (BPF_LD | BPF_IMM | BPF_DW)) {
          in.imm = mfd[j];
          in.src_reg = BPF_PSEUDO_MAP_FD;
          memcpy(cs[k].data + idx * sizeof in, &in, sizeof in);
        }
        break;
      }
    }
  }
}

static void cen_prog_line(const char* rel, const struct cen_cs* c, const char* verdict, int err) {
  cen_line("prog %s %s type=%s verdict=%s errno=%s", rel, c->old, c->tname, verdict, cen_ename(err));
}

static void cen_log_tail(const char* rel, const char* sec, int err, const char* log) {
  fprintf(stderr, "# %s %s: %s\n", rel, sec, cen_ename(err));
  size_t n = strlen(log);
  while (n && (log[n - 1] == '\n' || log[n - 1] == ' ')) n--;
  size_t s = n;
  for (int nl = 0; s > 0 && nl < 4; s--)
    if (log[s - 1] == '\n' && ++nl == 4) break;
  fprintf(stderr, "#   %.*s\n", (int)(n - s), log + s);
}

// loadCodeSections. *failed counts non-optional failures.
static void cen_load_code(const char* rel, int platform, const char* prefix, unsigned bl_ver, const char* license,
                          struct cen_cs* cs, int ncs, int* failed) {
  static char log[CEN_LOG_SZ + 1];
  char obj[128];
  cen_objname(rel, obj, sizeof obj);
  for (int i = 0; i < ncs; i++) {
    struct cen_cs* c = &cs[i];
    if (!c->has_pd) {  // "missing program definition! bad bpf.o build?"
      cen_prog_line(rel, c, "fail", EINVAL);
      cen.res->progs_set++, cen.res->progs_fail++, (*failed)++;
      continue;
    }
    const struct cen_prog_def* pd = &c->pd;
    const char* why = NULL;
    if (cen.kvers < pd->min_kver || cen.kvers >= pd->max_kver) why = "kver";
    else if (!platform && (bl_ver < pd->bl_min || bl_ver >= pd->bl_max)) why = "loader";
    else if (!platform) why = cen_ignored(pd->ignore);
    if (why) {
      char v[24];
      snprintf(v, sizeof v, "skip:%s", why);
      cen_prog_line(rel, c, v, 0);
      cen.res->progs_skip++;
      continue;
    }
    if (!platform && !cen_known_subdir(pd->pin_subdir)) {
      cen_prog_line(rel, c, "fail", ENOTDIR);
      cen.res->progs_set++, cen.res->progs_fail++, (*failed)++;
      continue;
    }
    if (c->notype) {  // fuse: the platform loader never sees the section when the kernel has no fuse bpf type
      cen_prog_line(rel, c, "notype", 0);
      cen.res->progs_set++, cen.res->progs_notype++;
      continue;
    }
    char pname[128];
    cen_strlcpy(pname, c->name, sizeof pname);
    char* dollar = strrchr(pname, '$');  // "$variant": the first selected one wins the pin
    if (dollar) *dollar = 0;
    char pin[512];
    snprintf(pin, sizeof pin, "%sprog_%s_%s", platform ? "" : (pd->pin_subdir[0] ? pd->pin_subdir : prefix), obj,
             pname);
    if (cen_pin_find(pin) >= 0) {
      cen_prog_line(rel, c, "reuse", 0);
      cen.res->progs_reuse++;
      continue;
    }
    union bpf_attr a;
    memset(&a, 0, sizeof a);
    memset(log, 0, sizeof log);
    a.prog_type = c->type;
    a.kern_version = cen.kvers;
    a.license = (uintptr_t)license;
    a.insns = (uintptr_t)c->data;
    a.insn_cnt = c->len / sizeof(struct bpf_insn);
    a.log_level = 1;
    a.log_buf = (uintptr_t)log;
    a.log_size = CEN_LOG_SZ;
    a.expected_attach_type = c->attach;
    if (cen_atleast(4, 15, 0)) cen_strlcpy(a.prog_name, c->name, sizeof a.prog_name);
    int fd = (int)cen_bpf(BPF_PROG_LOAD, &a), err = fd < 0 ? errno : 0;
    cen.res->progs_set++;
    if (fd >= 0) {
      close(fd);
      cen_pin_add(pin, -1);
      cen.res->progs_ok++;
      cen_prog_line(rel, c, "ok", 0);
      continue;
    }
    cen_log_tail(rel, c->old, err, log);
    cen.res->progs_fail++;
    if (err == EBADF) cen.res->progs_fail_ebadf++;
    if (!cen.res->first_fail_errno) {
      cen.res->first_fail_errno = err;
      snprintf(cen.res->first_fail_name, sizeof cen.res->first_fail_name, "%s:%s", rel, c->old);
    }
    if (!pd->optional) (*failed)++;  // an optional program may fail; the loader goes on
    cen_prog_line(rel, c, "fail", err);
  }
}

// loadProg + the object line. prefix: pin directory of the object's location.
static void cen_load_object(const char* dir, const char* rel, int platform, const char* prefix) {
  char path[1024];
  snprintf(path, sizeof path, "%s/%s", dir, rel);
  struct cen_elf e;
  if (cen_elf_open(&e, path)) {
    cen_line("obj %s fail:elf", rel);
    return;
  }
  int critical = cen_secidx(&e, "critical") >= 0;
  int li = cen_secidx(&e, "license");
  size_t ll = 0;
  const unsigned char* lp = cen_secdata(&e, li, &ll);
  if (!lp) {
    cen_line("obj %s fail:license", rel);
    cen_elf_free(&e);
    return;
  }
  char* license = calloc(1, ll + 1);
  memcpy(license, lp, ll);

  unsigned blmin = 0, blmax = 0x10000, blreq = 0, nbl = 0;
  size_t mapsz = sizeof(struct cen_map_def), progsz = sizeof(struct cen_prog_def);
  if (!platform) {
    blmin = cen_sec_u32(&e, "bpfloader_min_ver", 0);
    blmax = cen_sec_u32(&e, "bpfloader_max_ver", 0x10000);
    blreq = cen_sec_u32(&e, "bpfloader_min_required_ver", 0);
    nbl = cen_sec_u32(&e, "netbpfload_min_ver", 0);
    mapsz = cen_sec_u32(&e, "size_of_bpf_map_def", 32);
    progsz = cen_sec_u32(&e, "size_of_bpf_prog_def", 20);
    const char* skip = NULL;
    if (CEN_LOADER_VER < nbl || CEN_LOADER_VER < blmin || CEN_LOADER_VER >= blmax) skip = "skip:loader";
    if (skip) {
      cen_line("obj %s %s", rel, skip);
      goto done;
    }
    if (CEN_LOADER_VER < blreq || mapsz < 32 || progsz < 20) {
      cen_line("obj %s fail:required", rel);
      cen.res->objs_fail_critical += critical;
      goto done;
    }
  }

  struct cen_cs cs[CEN_MAXN];
  int ncs = cen_read_code(&e, platform, progsz, cs, CEN_MAXN);
  if (ncs < 0) {
    cen_line("obj %s fail:sections", rel);
    cen.res->objs_fail_critical += critical;
    goto done;
  }
  int mfd[CEN_MAXN], nmaps = 0, failed = 0;
  if (cen_create_maps(&e, rel, platform, prefix, mapsz, CEN_LOADER_VER, mfd, &nmaps, &failed)) {
    cen_line("obj %s fail:maps", rel);
    cen.res->objs_fail_critical += critical;
    goto done_cs;
  }
  cen_apply_relo(&e, cen_secidx(&e, "maps"), cs, ncs, mfd, nmaps);
  cen_load_code(rel, platform, prefix, CEN_LOADER_VER, license, cs, ncs, &failed);
  for (int i = 0; i < nmaps; i++) {  // shared (pinned) maps stay open
    int keep = 0;
    for (int k = 0; k < cen.npins; k++) keep |= cen.pinfd[k] == mfd[i];
    if (mfd[i] >= 0 && !keep) close(mfd[i]);
  }
  cen_line("obj %s %s", rel, !failed ? "ok" : critical ? "fail-critical" : "fail");
  if (failed && critical) cen.res->objs_fail_critical++;
done_cs:
  for (int i = 0; i < ncs; i++) free(cs[i].data), free(cs[i].rel);
done:
  free(license);
  cen_elf_free(&e);
}

// ---- driver ----
static int cen_strcmp(const void* a, const void* b) { return strcmp(*(char* const*)a, *(char* const*)b); }

static void cen_walk(const char* root, const char* sub, char** out, int* n, int cap) {
  char dir[1024];
  snprintf(dir, sizeof dir, "%s/%s", root, sub);
  DIR* d = opendir(dir);
  if (!d) return;
  struct dirent* de;
  while ((de = readdir(d))) {
    if (de->d_name[0] == '.') continue;
    char rel[1024];
    snprintf(rel, sizeof rel, "%s%s%s", sub, *sub ? "/" : "", de->d_name);
    char full[2100];
    snprintf(full, sizeof full, "%s/%s", root, rel);
    struct stat st;
    if (stat(full, &st)) continue;
    size_t l = strlen(rel);
    if (S_ISDIR(st.st_mode)) cen_walk(root, rel, out, n, cap);
    else if (l > 2 && !strcmp(rel + l - 2, ".o") && *n < cap) out[(*n)++] = strdup(rel);
  }
  closedir(d);
}

// "4.19.0" | "6.6.0" | "native" (uname -r); like the loaders, sub is capped at 255.
static int cen_parse_version(const char* v, unsigned* out) {
  unsigned a = 0, b = 0, c = 0;
  char rel[256];
  if (!strcmp(v, "native")) {
    struct utsname u;
    if (uname(&u)) return -1;
    cen_strlcpy(rel, u.release, sizeof rel);
    v = rel;
  }
  if (sscanf(v, "%u.%u.%u", &a, &b, &c) < 2 || a > 255 || b > 255) return -1;
  *out = CEN_KV(a, b, c > 255 ? 255 : c);
  return 0;
}

// Runs the census over ELFDIR for VERSION; sorted lines and a summary go to out.
static int census_run(const char* elfdir, const char* version, FILE* out, struct census_result* res) {
  memset(&cen, 0, sizeof cen);
  memset(res, 0, sizeof *res);
  cen.res = res;
  if (cen_parse_version(version, &cen.kvers)) {
    fprintf(stderr, "bad version %s\n", version);
    return -1;
  }
  static char* files[CEN_MAXN];
  int nf = 0;
  cen_walk(elfdir, "", files, &nf, CEN_MAXN);
  if (!nf) {
    fprintf(stderr, "no .o files under %s\n", elfdir);
    return -1;
  }
  qsort(files, nf, sizeof files[0], cen_strcmp);
  for (int i = 0; i < nf; i++) {
    int platform = strncmp(files[i], "apex/", 5) != 0;
    char prefix[256] = "";
    if (!platform) {  // locations[].prefix: the directory under etc/bpf/
      char* slash = strrchr(files[i], '/');
      char dirpart[1024];
      cen_strlcpy(dirpart, files[i], slash - files[i] + 1);
      char* sd = strrchr(dirpart, '/');
      const char* last = sd ? sd + 1 : dirpart;
      if (strcmp(last, "bpf")) snprintf(prefix, sizeof prefix, "%s/", last);
      else cen_strlcpy(prefix, "tethering/", sizeof prefix);
    }
    cen_load_object(elfdir, files[i], platform, prefix);
  }
  qsort(cen.lines, cen.nlines, sizeof cen.lines[0], cen_strcmp);
  for (int i = 0; i < cen.nlines; i++) fprintf(out, "%s\n", cen.lines[i]);
  fprintf(out,
          "summary kvers=0x%x progs_set=%d ok=%d fail=%d notype=%d reuse=%d skip=%d maps_set=%d ok=%d "
          "fail=%d reuse=%d skip=%d critical_fail=%d\n",
          cen.kvers, res->progs_set, res->progs_ok, res->progs_fail, res->progs_notype, res->progs_reuse,
          res->progs_skip, res->maps_set, res->maps_ok, res->maps_fail, res->maps_reuse, res->maps_skip,
          res->objs_fail_critical);
  return 0;
}

#ifndef CENSUS_NO_MAIN
int main(int argc, char** argv) {
  const char* dir = "test/ebpf-census/elf";
  int a = 1;
  if (argc > 2 && !strcmp(argv[1], "-d")) dir = argv[2], a = 3;
  if (argc != a + 1) {
    fprintf(stderr, "usage: %s [-d ELFDIR] 4.19.0|6.6.0|native\n", argv[0]);
    return 2;
  }
  struct census_result r;
  return census_run(dir, argv[a], stdout, &r) ? 2 : 0;
}
#endif
