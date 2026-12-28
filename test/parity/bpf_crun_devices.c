#define _GNU_SOURCE
// What crun does for the per-container device cgroup (src/libcrun/ebpf.c, libcrun_ebpf_load and
// ebpf_attach_program): BPF_PROG_LOAD of a BPF_PROG_TYPE_CGROUP_DEVICE program with license "GPL"
// (systemd-style prologue: type, access, major, minor into r2..r5; one JNE chain per rule; final
// r0 = 0 deny), then BPF_PROG_QUERY of the cgroup2 directory (prog_cnt 64), and with one program
// installed an atomic BPF_PROG_ATTACH of BPF_F_ALLOW_MULTI|BPF_F_REPLACE (replace_bpf_fd from
// BPF_PROG_GET_FD_BY_ID); otherwise attach with BPF_F_ALLOW_MULTI and detach every old program
// (GET_FD_BY_ID, BPF_PROG_DETACH with attach_bpf_fd, ENOENT ignored). Attr size is the full
// union bpf_attr of newer headers (zero tail) as crun passes it. Runs in fresh child cgroups;
// default runsc flags plus cgroup2 only (no --ebpf, as in podman-portable): the part the upstream stub
// supports, without program ids (GET_INFO) and GET_FD_BY_ID; bpf_crun_devices_full.c has the rest.
// parity-runsc-flags: --in-sandbox-cgroup=v2
#include <sys/mount.h>

#include "ebpf.h"

#define F_REPLACE 4
#define AT_CGROUP_DEVICE 6
#define CRUN_ATTR_SIZE 256  // larger than any kernel's known attr: the tail is zero

static long bpf_big(int cmd, struct attr* a) { return syscall(__NR_bpf, cmd, a, CRUN_ATTR_SIZE); }

// crun's ebpf_prog_load: no log first.
static int crun_load(const struct insn* insns, uint32_t n, const char* name) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, T_PROG_CGROUP_DEVICE);
  p32(&a, 4, n);
  p64(&a, 8, (uintptr_t)insns);
  p64(&a, 16, (uintptr_t) "GPL");
  if (name) strncpy((char*)a.b + 48, name, 15);
  return (int)bpf_big(B_PROG_LOAD, &a);
}

// Same, with log_level 1 as crun's retry does (the log stays empty on success).
static int crun_load_log(const struct insn* insns, uint32_t n) {
  static char log[8192];
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, T_PROG_CGROUP_DEVICE);
  p32(&a, 4, n);
  p64(&a, 8, (uintptr_t)insns);
  p64(&a, 16, (uintptr_t) "GPL");
  p32(&a, 24, 1);
  p32(&a, 28, sizeof(log));
  p64(&a, 32, (uintptr_t)log);
  return (int)bpf_big(B_PROG_LOAD, &a);
}

// crun's prologue: r2 = type, r3 = access, r4 = major, r5 = minor.
#define DEV_PRE                                                                         \
  INSN(0x61, 2, 1, 0, 0), INSN(0x54, 2, 0, 0, 0xFFFF), INSN(0x61, 3, 1, 0, 0), INSN(0x74, 3, 0, 0, 16), \
      INSN(0x61, 4, 1, 4, 0), INSN(0x61, 5, 1, 8, 0)
// A rule for char device major:minor, any access (crun's bpf_program_append_dev).
#define DEV_RULE(accept, major, minor)                                                                \
  INSN(0x55, 2, 0, 4, 2), INSN(0x55, 4, 0, 3, (major)), INSN(0x55, 5, 0, 2, (minor)),                 \
      INSN(I_MOV_IMM, 0, 0, 0, (accept)), INSN(I_EXIT, 0, 0, 0, 0)
#define DEV_ACCEPT INSN(I_MOV_IMM, 0, 0, 0, 1), INSN(I_EXIT, 0, 0, 0, 0)
#define DEV_DENY INSN(I_MOV_IMM, 0, 0, 0, 0), INSN(I_EXIT, 0, 0, 0, 0)

// Allow everything.
static const struct insn allow_all[] = {DEV_PRE, DEV_ACCEPT};
// Deny char 1:3 (/dev/null), allow the rest.
static const struct insn deny_null[] = {DEV_PRE, DEV_RULE(0, 1, 3), DEV_ACCEPT};
// Container style: allow char 1:3 only, deny the rest.
static const struct insn only_null[] = {DEV_PRE, DEV_RULE(1, 1, 3), DEV_DENY};

static int load_all(const struct insn* p, uint32_t n) { return crun_load(p, n, "crun_dev"); }
#define LOAD(p) load_all(p, NINSN(p))

static long attach_x(int cg, int prog, uint32_t flags, int replace_fd) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, cg);
  p32(&a, 4, prog);
  p32(&a, 8, AT_CGROUP_DEVICE);
  p32(&a, 12, flags);
  p32(&a, 16, replace_fd);
  return bpf_big(B_PROG_ATTACH, &a);
}

static long detach_x(int cg, int prog) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, cg);
  p32(&a, 4, prog);
  p32(&a, 8, AT_CGROUP_DEVICE);
  return bpf_big(B_PROG_DETACH, &a);
}

// crun's read_all_progs: query with room for 64, flags returned in *flags.
static long query_x(int cg, uint32_t* ids, uint32_t* cnt, uint32_t* flags) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, cg);
  p32(&a, 4, AT_CGROUP_DEVICE);
  p64(&a, 16, (uintptr_t)ids);
  p32(&a, 24, 64);
  long r = bpf_big(B_PROG_QUERY, &a);
  *cnt = g32(a.b, 24);
  *flags = g32(a.b, 12);
  return r;
}

static void expect_n(int cg, uint32_t n, uint32_t want_flags, const char* what) {
  uint32_t ids[64] = {0}, cnt = 0, flags = 99;
  CHECK(query_x(cg, ids, &cnt, &flags) == 0, "%s: query", what);
  CHECK(cnt == n, "%s: count %u, want %u", what, cnt, n);
  CHECK(n == 0 || flags == want_flags, "%s: attach_flags %u, want %u", what, flags, want_flags);
}

static int cg_open(const char* path) { return open(path, O_RDONLY | O_DIRECTORY); }

int main(void) {
  CHECK_OK(mkdir("/tmp/cg", 0755));
  CHECK_OK(mount("cgroup2", "/tmp/cg", "cgroup2", 0, NULL));
  CHECK_OK(mkdir("/tmp/cg/dv1", 0755));
  CHECK_OK(mkdir("/tmp/cg/dv2", 0755));
  int c1 = cg_open("/tmp/cg/dv1"), c2 = cg_open("/tmp/cg/dv2");
  CHECK(c1 >= 0 && c2 >= 0, "cgroup fds");
  if (c1 < 0 || c2 < 0) PARITY_DONE();

  int pa = LOAD(allow_all), pb = LOAD(deny_null), pc = LOAD(only_null);
  CHECK(pa >= 0 && pb >= 0 && pc >= 0, "PROG_LOAD");
  if (pa < 0 || pb < 0 || pc < 0) PARITY_DONE();
  int pl = crun_load_log(deny_null, NINSN(deny_null));
  CHECK(pl >= 0, "PROG_LOAD with log_level 1");
  if (pl >= 0) close(pl);

  // ALLOW_MULTI attach, query count and flags (ids are not compared: no GET_INFO without --ebpf).
  expect_n(c1, 0, 0, "empty");
  CHECK_OK(attach_x(c1, pa, F_ALLOW_MULTI, 0));
  expect_n(c1, 1, F_ALLOW_MULTI, "after attach");
  CHECK_ERRNO(attach_x(c1, pa, F_ALLOW_MULTI, 0), EINVAL);
  expect_n(c1, 1, F_ALLOW_MULTI, "after the refused second attach");

  // crun's atomic update: replace the installed program (its fd is at hand here).
  CHECK_OK(attach_x(c1, pb, F_ALLOW_MULTI | F_REPLACE, pa));
  expect_n(c1, 1, F_ALLOW_MULTI, "after replace");

  // Without replace: attach the new one, detach the old by attach_bpf_fd.
  CHECK_OK(attach_x(c1, pc, F_ALLOW_MULTI, 0));
  expect_n(c1, 2, F_ALLOW_MULTI, "two attached");
  CHECK_OK(detach_x(c1, pb));
  expect_n(c1, 1, F_ALLOW_MULTI, "after detaching the old one");
  CHECK_OK(detach_x(c1, pc));
  expect_n(c1, 0, 0, "after detach");

  // flags 0: a second attach replaces the first; another flag mode is refused.
  CHECK_OK(attach_x(c2, pa, 0, 0));
  expect_n(c2, 1, 0, "flags 0");
  CHECK_OK(attach_x(c2, pb, 0, 0));
  expect_n(c2, 1, 0, "flags 0 twice");
  CHECK_ERRNO(attach_x(c2, pc, F_ALLOW_MULTI, 0), EPERM);
  CHECK_OK(detach_x(c2, pb));
  expect_n(c2, 0, 0, "flags 0 detached");

  close(c1);
  close(c2);
  rmdir("/tmp/cg/dv1");
  rmdir("/tmp/cg/dv2");
  umount("/tmp/cg");
  PARITY_DONE();
}
