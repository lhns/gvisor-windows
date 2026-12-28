#define _GNU_SOURCE
// What crun does for the per-container device cgroup (src/libcrun/ebpf.c, libcrun_ebpf_load and
// ebpf_attach_program): BPF_PROG_LOAD of a BPF_PROG_TYPE_CGROUP_DEVICE program with license "GPL"
// (systemd-style prologue: type, access, major, minor into r2..r5; one JNE chain per rule; final
// r0 = 0 deny), then BPF_PROG_QUERY of the cgroup2 directory (prog_cnt 64), and with one program
// installed an atomic BPF_PROG_ATTACH of BPF_F_ALLOW_MULTI|BPF_F_REPLACE (replace_bpf_fd from
// BPF_PROG_GET_FD_BY_ID); otherwise attach with BPF_F_ALLOW_MULTI and detach every old program
// (GET_FD_BY_ID, BPF_PROG_DETACH with attach_bpf_fd, ENOENT ignored). Attr size is the full
// union bpf_attr of newer headers (zero tail) as crun passes it. Runs in fresh child cgroups;
// a process in the cgroup then sees EPERM on opening a denied char device (default runsc flags
// plus cgroup2 only: no --ebpf, as in podman-portable).
// parity-runsc-flags: --in-sandbox-cgroup=v2
// parity-skip: needs --ebpf objects (GET_FD_BY_ID, GET_INFO) and cgroup device enforcement in the default config; not a regression (stub as in v0.11.0)
// Passes natively. Under runsc without --ebpf (the upstream bpf stub) it showed: OBJ_GET_INFO_BY_FD and
// BPF_PROG_GET_FD_BY_ID give EINVAL (no prog id, no ENOENT for an unknown id), so crun's update swap
// leaves old programs attached (count 3 / 2 instead of 1 / 0), MULTI|REPLACE with a non-attached
// replace fd gives EINVAL not ENOENT, and the device rules are not enforced (/dev/null opens under a
// deny-1:3 program, /dev/zero under allow-only-1:3). The enforced-free part is bpf_crun_devices.c.
#include <sys/mount.h>

#include "ebpf.h"

enum { B_GET_FD_BY_ID = 13 };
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

static int fd_by_id(uint32_t id) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, id);
  return (int)bpf_big(B_GET_FD_BY_ID, &a);
}

static void expect(int cg, const uint32_t* want, uint32_t n, uint32_t want_flags, const char* what) {
  uint32_t ids[64] = {0}, cnt = 0, flags = 99;
  long r = query_x(cg, ids, &cnt, &flags);
  CHECK(r == 0, "%s: query", what);
  CHECK(cnt == n, "%s: count %u, want %u", what, cnt, n);
  CHECK(n == 0 || flags == want_flags, "%s: attach_flags %u, want %u", what, flags, want_flags);
  for (uint32_t i = 0; i < n && i < 64; i++) CHECK(ids[i] == want[i], "%s: id[%u] %u, want %u", what, i, ids[i], want[i]);
  CHECK(ids[n] == 0, "%s: more ids than the count", what);
}

// crun's ebpf_attach_program, one attempt: the programs installed so far are replaced by prog.
static void crun_install(int cg, int prog, const char* what) {
  uint32_t ids[64] = {0}, cnt = 0, flags = 0;
  CHECK(query_x(cg, ids, &cnt, &flags) == 0, "%s: query", what);
  if (cnt == 1) {
    int rfd = fd_by_id(ids[0]);
    CHECK(rfd >= 0, "%s: GET_FD_BY_ID", what);
    if (rfd >= 0) {
      CHECK_OK(attach_x(cg, prog, F_ALLOW_MULTI | F_REPLACE, rfd));
      close(rfd);
    }
    return;
  }
  CHECK_OK(attach_x(cg, prog, F_ALLOW_MULTI, 0));
  for (uint32_t i = 0; i < cnt; i++) {
    int fd = fd_by_id(ids[i]);
    if (fd < 0) continue;
    CHECK_OK(detach_x(cg, fd));
    close(fd);
  }
}

// open(path) in a forked process that first joined the cgroup dir; returns 0 or the errno.
static int open_in(const char* cgdir, const char* path) {
  int p[2];
  CHECK_OK(pipe(p));
  pid_t pid = fork();
  if (pid == 0) {
    char f[128];
    snprintf(f, sizeof(f), "%s/cgroup.procs", cgdir);
    int fd = open(f, O_WRONLY);
    char s[16];
    int n = snprintf(s, sizeof(s), "%d", getpid());
    int e = (fd < 0 || write(fd, s, n) != n) ? 1000 + errno : 0;
    if (!e) {
      int o = open(path, O_RDWR);
      e = o < 0 ? errno : 0;
    }
    if (write(p[1], &e, sizeof(e)) < 0) _exit(1);
    _exit(0);
  }
  int e = -1;
  close(p[1]);
  if (read(p[0], &e, sizeof(e)) != sizeof(e)) e = -2;
  close(p[0]);
  waitpid(pid, NULL, 0);
  return e;
}

static int cg_open(const char* path) { return open(path, O_RDONLY | O_DIRECTORY); }

int main(void) {
  CHECK_OK(mkdir("/tmp/cg", 0755));
  CHECK_OK(mount("cgroup2", "/tmp/cg", "cgroup2", 0, NULL));
  CHECK_OK(mkdir("/tmp/cg/dv1", 0755));
  CHECK_OK(mkdir("/tmp/cg/dv2", 0755));
  CHECK_OK(mkdir("/tmp/cg/dv3", 0755));
  int c1 = cg_open("/tmp/cg/dv1"), c2 = cg_open("/tmp/cg/dv2"), c3 = cg_open("/tmp/cg/dv3");
  CHECK(c1 >= 0 && c2 >= 0 && c3 >= 0, "cgroup fds");
  if (c1 < 0 || c2 < 0 || c3 < 0) PARITY_DONE();

  // 1-3: load, attach with ALLOW_MULTI, query.
  int pa = LOAD(allow_all);
  CHECK(pa >= 0, "PROG_LOAD allow_all");
  if (pa < 0) PARITY_DONE();
  int pl = crun_load_log(deny_null, NINSN(deny_null));
  CHECK(pl >= 0, "PROG_LOAD with log_level 1");
  if (pl >= 0) close(pl);
  uint32_t ida = prog_id(pa);
  CHECK(ida != 0, "program id");
  expect(c1, NULL, 0, 0, "empty");
  CHECK_OK(attach_x(c1, pa, F_ALLOW_MULTI, 0));
  uint32_t w1[] = {ida};
  expect(c1, w1, 1, F_ALLOW_MULTI, "after attach");
  // The same program twice is refused.
  CHECK_ERRNO(attach_x(c1, pa, F_ALLOW_MULTI, 0), EINVAL);

  // 4: crun's update with one program installed: atomic replace.
  int pb = LOAD(deny_null);
  CHECK(pb >= 0, "PROG_LOAD deny_null");
  uint32_t idb = prog_id(pb);
  crun_install(c1, pb, "replace");
  uint32_t w2[] = {idb};
  expect(c1, w2, 1, F_ALLOW_MULTI, "after replace");
  // The old program is gone: its fd id still resolves (we hold pa) but it is not attached.
  // A replace fd that is not attached is ENOENT (crun retries on it).
  int px = LOAD(allow_all);
  CHECK_ERRNO(attach_x(c1, px, F_ALLOW_MULTI | F_REPLACE, pa), ENOENT);
  expect(c1, w2, 1, F_ALLOW_MULTI, "after the refused replace");

  // 4b: with two programs installed crun attaches the new one and detaches the old ones.
  int pc = LOAD(only_null);
  uint32_t idc = prog_id(pc);
  CHECK_OK(attach_x(c1, pc, F_ALLOW_MULTI, 0));
  uint32_t w3[] = {idb, idc};
  expect(c1, w3, 2, F_ALLOW_MULTI, "two attached");
  int pd = LOAD(allow_all);
  uint32_t idd = prog_id(pd);
  crun_install(c1, pd, "multi swap");
  uint32_t w4[] = {idd};
  expect(c1, w4, 1, F_ALLOW_MULTI, "after multi swap");
  // Detaching a program that is no longer attached is ENOENT (crun ignores it).
  CHECK_ERRNO(detach_x(c1, pb), ENOENT);
  // GET_FD_BY_ID of an unknown id is ENOENT.
  errno = 0;
  CHECK(fd_by_id(0x7ffffff0) < 0 && errno == ENOENT, "GET_FD_BY_ID of an unknown id");

  // 5: detach the remaining one, count 0.
  CHECK_OK(detach_x(c1, pd));
  expect(c1, NULL, 0, 0, "after detach");

  // 6: flags 0 (crun's older path): a second attach replaces the first.
  CHECK_OK(attach_x(c2, pa, 0, 0));
  uint32_t w5[] = {ida};
  expect(c2, w5, 1, 0, "flags 0");
  CHECK_OK(attach_x(c2, pb, 0, 0));
  uint32_t w6[] = {idb};
  expect(c2, w6, 1, 0, "flags 0 replaced");
  // Another flag mode on a cgroup that has a flags 0 program is refused.
  CHECK_ERRNO(attach_x(c2, pc, F_ALLOW_MULTI, 0), EPERM);
  CHECK_OK(detach_x(c2, pb));
  expect(c2, NULL, 0, 0, "flags 0 detached");

  // 7: the device rules reach a process in the cgroup.
  CHECK(open_in("/tmp/cg/dv3", "/dev/null") == 0, "no program: /dev/null opens");
  CHECK_OK(attach_x(c3, pb, F_ALLOW_MULTI, 0));  // deny char 1:3
  int e = open_in("/tmp/cg/dv3", "/dev/null");
  CHECK(e == EPERM, "deny 1:3: /dev/null is EPERM, got %d", e);
  CHECK(open_in("/tmp/cg/dv3", "/dev/zero") == 0, "deny 1:3: /dev/zero opens");
  int fd0 = open("/dev/null", O_RDWR);
  CHECK(fd0 >= 0, "a process outside the cgroup opens /dev/null");
  if (fd0 >= 0) close(fd0);
  // crun-style update to a deny-by-default program that allows only 1:3.
  crun_install(c3, pc, "container program");
  CHECK(open_in("/tmp/cg/dv3", "/dev/null") == 0, "allow only 1:3: /dev/null opens");
  e = open_in("/tmp/cg/dv3", "/dev/zero");
  CHECK(e == EPERM, "allow only 1:3: /dev/zero is EPERM, got %d", e);
  // Detached: everything opens again.
  CHECK_OK(detach_x(c3, pc));
  CHECK(open_in("/tmp/cg/dv3", "/dev/zero") == 0, "detached: /dev/zero opens");

  close(c1);
  close(c2);
  close(c3);
  rmdir("/tmp/cg/dv1");
  rmdir("/tmp/cg/dv2");
  rmdir("/tmp/cg/dv3");
  umount("/tmp/cg");
  PARITY_DONE();
}
