#define _GNU_SOURCE
// A device cgroup program as crun attaches it takes effect: a process in the cgroup gets EPERM
// opening a char device the program denies (deny 1:3, then allow only 1:3).
// parity-runsc-flags: --in-sandbox-cgroup=v2
// parity-skip: ADR 0079: CGROUP_DEVICE is store-only (owner decision), no enforcement
// Passes natively; under runsc /dev/null and /dev/zero still open (no enforcement).
#include <sys/mount.h>

#include "ebpf.h"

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
  CHECK_OK(mkdir("/tmp/cg/dv3", 0755));
  int c3 = cg_open("/tmp/cg/dv3");
  CHECK(c3 >= 0, "cgroup fd");
  if (c3 < 0) PARITY_DONE();
  int pb = LOAD(deny_null), pc = LOAD(only_null);
  CHECK(pb >= 0 && pc >= 0, "PROG_LOAD");
  if (pb < 0 || pc < 0) PARITY_DONE();

  CHECK(open_in("/tmp/cg/dv3", "/dev/null") == 0, "no program: /dev/null opens");
  CHECK_OK(attach_x(c3, pb, F_ALLOW_MULTI, 0));  // deny char 1:3
  int e = open_in("/tmp/cg/dv3", "/dev/null");
  CHECK(e == EPERM, "deny 1:3: /dev/null is EPERM, got %d", e);
  CHECK(open_in("/tmp/cg/dv3", "/dev/zero") == 0, "deny 1:3: /dev/zero opens");
  int fd0 = open("/dev/null", O_RDWR);
  CHECK(fd0 >= 0, "a process outside the cgroup opens /dev/null");
  if (fd0 >= 0) close(fd0);
  CHECK_OK(detach_x(c3, pb));
  CHECK_OK(attach_x(c3, pc, F_ALLOW_MULTI, 0));  // allow only 1:3
  CHECK(open_in("/tmp/cg/dv3", "/dev/null") == 0, "allow only 1:3: /dev/null opens");
  e = open_in("/tmp/cg/dv3", "/dev/zero");
  CHECK(e == EPERM, "allow only 1:3: /dev/zero is EPERM, got %d", e);
  CHECK_OK(detach_x(c3, pc));
  CHECK(open_in("/tmp/cg/dv3", "/dev/zero") == 0, "detached: /dev/zero opens");

  close(c3);
  rmdir("/tmp/cg/dv3");
  umount("/tmp/cg");
  PARITY_DONE();
}
