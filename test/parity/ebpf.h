// Helpers for the eBPF parity cases (ADR 0079). bpf_attr is built by offset so
// the cases do not depend on the container's uapi headers, which are older
// than the kernel the Sentry ports.
#ifndef PARITY_EBPF_H
#define PARITY_EBPF_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <fcntl.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

#define ENOTSUPP_ 524

enum {
  B_MAP_CREATE = 0,
  B_MAP_LOOKUP_ELEM = 1,
  B_MAP_UPDATE_ELEM = 2,
  B_MAP_DELETE_ELEM = 3,
  B_MAP_GET_NEXT_KEY = 4,
  B_PROG_LOAD = 5,
  B_OBJ_PIN = 6,
  B_OBJ_GET = 7,
  B_OBJ_GET_INFO_BY_FD = 15,
};

enum {
  T_HASH = 1,
  T_ARRAY = 2,
  T_PERCPU_HASH = 5,
  T_PERCPU_ARRAY = 6,
  T_DEVMAP_HASH = 25,
  T_RINGBUF = 27,
  T_PROG_CGROUP_DEVICE = 15,
};

#define F_RDONLY (1 << 3)
#define F_WRONLY (1 << 4)
#define F_RDONLY_PROG (1 << 7)
#define BPFFS_MAGIC 0xcafe4a11u

struct attr {
  unsigned char b[512];
};

static void p32(struct attr* a, int off, uint32_t v) { memcpy(a->b + off, &v, 4); }
static void p64(struct attr* a, int off, uint64_t v) { memcpy(a->b + off, &v, 8); }
static uint32_t g32(const void* p, int off) {
  uint32_t v;
  memcpy(&v, (const char*)p + off, 4);
  return v;
}
static uint64_t g64(const void* p, int off) {
  uint64_t v;
  memcpy(&v, (const char*)p + off, 8);
  return v;
}

static long bpf(int cmd, struct attr* a, unsigned size) { return syscall(__NR_bpf, cmd, a, size); }
// Linux's own attr size for these commands is larger; 128 covers every field
// the cases use and is a size both the container's kernel and the Sentry know.
#define ASZ 128

// Unbuffered output: a crash of the sandbox must not lose what was printed.
__attribute__((constructor)) static void unbuffer_stdout(void) { setvbuf(stdout, NULL, _IONBF, 0); }

// map_create: offsets in union bpf_attr.
static int map_create_full(uint32_t type, uint32_t ks, uint32_t vs, uint32_t max, uint32_t flags,
                           const char* name) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, type);
  p32(&a, 4, ks);
  p32(&a, 8, vs);
  p32(&a, 12, max);
  p32(&a, 16, flags);
  if (name) strncpy((char*)a.b + 28, name, 16);
  return (int)bpf(B_MAP_CREATE, &a, ASZ);
}
static int map_create(uint32_t type, uint32_t ks, uint32_t vs, uint32_t max, uint32_t flags) {
  return map_create_full(type, ks, vs, max, flags, NULL);
}

static long elem_op(int cmd, int fd, const void* key, void* value, uint64_t flags) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, fd);
  p64(&a, 8, (uintptr_t)key);
  p64(&a, 16, (uintptr_t)value);
  p64(&a, 24, flags);
  return bpf(cmd, &a, ASZ);
}
static long map_lookup(int fd, const void* key, void* value) {
  return elem_op(B_MAP_LOOKUP_ELEM, fd, key, value, 0);
}
static long map_update(int fd, const void* key, const void* value, uint64_t flags) {
  return elem_op(B_MAP_UPDATE_ELEM, fd, key, (void*)value, flags);
}
static long map_delete(int fd, const void* key) { return elem_op(B_MAP_DELETE_ELEM, fd, key, NULL, 0); }
static long map_next(int fd, const void* key, void* next) {
  return elem_op(B_MAP_GET_NEXT_KEY, fd, key, next, 0);
}

// A CGROUP_DEVICE program: r0 = 1; exit.
static int prog_load_dev(const char* name) {
  static const unsigned char insns[16] = {0xb7, 0, 0, 0, 1, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0};
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, T_PROG_CGROUP_DEVICE);
  p32(&a, 4, 2);
  p64(&a, 8, (uintptr_t)insns);
  p64(&a, 16, (uintptr_t) "GPL");
  if (name) strncpy((char*)a.b + 48, name, 16);
  return (int)bpf(B_PROG_LOAD, &a, 128);
}

static long obj_pin(int fd, const char* path) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p64(&a, 0, (uintptr_t)path);
  p32(&a, 8, fd);
  return bpf(B_OBJ_PIN, &a, ASZ);
}
static long obj_get(const char* path, uint32_t file_flags) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p64(&a, 0, (uintptr_t)path);
  p32(&a, 12, file_flags);
  return bpf(B_OBJ_GET, &a, ASZ);
}

// info_by_fd: fills buf (len bytes) and returns the syscall result.
static long obj_info(int fd, void* buf, uint32_t len) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, fd);
  p32(&a, 4, len);
  p64(&a, 8, (uintptr_t)buf);
  long r = bpf(B_OBJ_GET_INFO_BY_FD, &a, ASZ);
  return r;
}

// The sandbox's possible-CPU count, from /sys/devices/system/cpu/possible
// ("0-N" or "0").
static int possible_cpus(void) {
  char buf[64] = {0};
  int fd = open("/sys/devices/system/cpu/possible", O_RDONLY);
  if (fd < 0) return -1;
  ssize_t n = read(fd, buf, sizeof(buf) - 1);
  close(fd);
  if (n <= 0) return -1;
  char* dash = strchr(buf, '-');
  return (dash ? atoi(dash + 1) : 0) + 1;
}

// --- PROG_LOAD through the verifier (ebpf_prog_*.c) ---

enum {
  B_PROG_ATTACH = 8,
  B_PROG_DETACH = 9,
  B_PROG_QUERY = 16,
};

enum {
  PT_SOCKET_FILTER = 1,
  PT_KPROBE = 2,
  PT_SCHED_CLS = 3,
  PT_SCHED_ACT = 4,
  PT_TRACEPOINT = 5,
  PT_XDP = 6,
  PT_CGROUP_SKB = 8,
  PT_CGROUP_SOCK = 9,
  PT_CGROUP_SOCK_ADDR = 18,
  PT_CGROUP_SOCKOPT = 25,
};

// bpf_attach_type values.
enum {
  AT_INGRESS = 0,
  AT_EGRESS = 1,
  AT_SOCK_CREATE = 2,
  AT_INET4_BIND = 8,
  AT_INET4_CONNECT = 10,
  AT_INET6_CONNECT = 11,
  AT_UDP4_SENDMSG = 14,
  AT_GETSOCKOPT = 21,
  AT_SETSOCKOPT = 22,
  AT_SOCK_RELEASE = 34,
};

#define F_ALLOW_OVERRIDE 1
#define F_ALLOW_MULTI 2

// struct bpf_insn.
struct insn {
  uint8_t code;
  uint8_t regs;
  int16_t off;
  int32_t imm;
};
#define INSN(c, d, s, o, i) {(c), (uint8_t)(((s) << 4) | (d)), (o), (i)}
#define NINSN(a) ((uint32_t)(sizeof(a) / sizeof((a)[0])))
#define I_MOV_IMM 0xb7
#define I_MOV_REG 0xbf
#define I_ADD_IMM 0x07
#define I_EXIT 0x95
#define I_CALL 0x85
#define I_LDX_DW 0x79
#define I_ST_W 0x62
#define I_LD_IMM64 0x18

// r0 = v; exit.
#define RET_PROG(name, v) static const struct insn name[] = {INSN(I_MOV_IMM, 0, 0, 0, (v)), INSN(I_EXIT, 0, 0, 0, 0)}

// The options of a PROG_LOAD. Zero values are the usual defaults.
struct pl {
  uint32_t type, expected, flags, kern_version;
  const char* name;
  int no_license;
  char* log;
  uint32_t log_level, log_size;
  uint32_t prog_btf_fd, func_info_cnt, attach_btf_id;
  uint32_t attr_size;  // 0: 128; log_true_size (offset 140) needs more
  const void* insns;   // overrides the insns argument (for a bad pointer)
};
#define PL_TRUE_SIZE_OFF 140

// Returns the fd or -1; the attr after the call is in *out if out is set.
static int prog_load_ex(const struct pl* o, const void* insns, uint32_t n, struct attr* out) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, o->type);
  p32(&a, 4, n);
  p64(&a, 8, (uintptr_t)(o->insns ? o->insns : insns));
  p64(&a, 16, o->no_license ? 0 : (uintptr_t) "GPL");
  p32(&a, 24, o->log_level);
  p32(&a, 28, o->log_size);
  p64(&a, 32, (uintptr_t)o->log);
  p32(&a, 40, o->kern_version);
  p32(&a, 44, o->flags);
  if (o->name) strncpy((char*)a.b + 48, o->name, 16);
  p32(&a, 68, o->expected);
  p32(&a, 72, o->prog_btf_fd);
  p32(&a, 88, o->func_info_cnt);
  p32(&a, 108, o->attach_btf_id);
  int r = (int)bpf(B_PROG_LOAD, &a, o->attr_size ? o->attr_size : ASZ);
  if (out) *out = a;
  return r;
}

// A program of the type with the expected attach type, no log.
static int load_t(uint32_t type, uint32_t expected, const struct insn* insns, uint32_t n) {
  struct pl o;
  memset(&o, 0, sizeof(o));
  o.type = type;
  o.expected = expected;
  return prog_load_ex(&o, insns, n, NULL);
}

// bpf_prog_info of a program fd: the first 224 bytes (through verified_insns).
#define PROG_INFO_LEN 224
static long prog_info(int fd, void* buf) {
  memset(buf, 0, PROG_INFO_LEN);
  return obj_info(fd, buf, PROG_INFO_LEN);
}
static uint32_t prog_id(int fd) {
  char info[PROG_INFO_LEN];
  if (prog_info(fd, info) < 0) return 0;
  return g32(info, 4);
}
static uint32_t map_id(int fd) {
  char info[88];
  memset(info, 0, sizeof(info));
  if (obj_info(fd, info, sizeof(info)) < 0) return 0;
  return g32(info, 4);
}

static long prog_attach(int target, int prog, uint32_t atype, uint32_t flags) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, target);
  p32(&a, 4, prog);
  p32(&a, 8, atype);
  p32(&a, 12, flags);
  return bpf(B_PROG_ATTACH, &a, ASZ);
}

// BPF_PROG_DETACH; prog is the program fd (0 or -1 for none).
static long prog_detach(int target, int prog, uint32_t atype) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, target);
  p32(&a, 4, prog);
  p32(&a, 8, atype);
  return bpf(B_PROG_DETACH, &a, ASZ);
}

// BPF_PROG_QUERY of a cgroup: *cnt is the room in ids on input and the number
// attached on output.
static long prog_query_f(int target, uint32_t atype, uint32_t qflags, uint32_t* ids, uint32_t* cnt, uint32_t* flags) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, target);
  p32(&a, 4, atype);
  p32(&a, 8, qflags);
  p64(&a, 16, (uintptr_t)ids);
  p32(&a, 24, *cnt);
  long r = bpf(B_PROG_QUERY, &a, ASZ);
  *cnt = g32(a.b, 24);
  *flags = g32(a.b, 12);
  return r;
}

static long prog_query(int target, uint32_t atype, uint32_t* ids, uint32_t* cnt, uint32_t* flags) {
  return prog_query_f(target, atype, 0, ids, cnt, flags);
}

#define QUERY_EFFECTIVE 1

static int sysctl_unpriv(void) {
  char b[16] = {0};
  int fd = open("/proc/sys/kernel/unprivileged_bpf_disabled", O_RDONLY);
  if (fd < 0) return -1;
  if (read(fd, b, sizeof(b) - 1) <= 0) b[0] = 0;
  close(fd);
  return atoi(b);
}

static uint32_t round8(uint32_t v) { return (v + 7) & ~7u; }

// Mounts a fresh bpffs on path (created if needed).
static int mount_bpffs(const char* path) {
  mkdir(path, 0755);
  return mount("bpf", path, "bpf", 0, NULL);
}

#endif
