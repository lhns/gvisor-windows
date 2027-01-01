#define _GNU_SOURCE
// CGROUP_SOCKOPT programs on a fresh cgroup2 child the process moved into
// (__cgroup_bpf_run_filter_setsockopt / _getsockopt): a deny gives EPERM; a
// program that changes optval changes what is set / returned; optlen 0 means
// "use the original" (the program's own buffer changes are dropped). With a NULL optval the kernel does not
// range-check what the program leaves in optlen (it only writes it back), so optlen -2 must not break the
// sandbox (ADR 0087 B1: runsc built a -2 byte slice and panicked).
// parity-runsc-flags: --ebpf --in-sandbox-cgroup=v2
#include "ebpf_sock.h"

// bpf_sockopt: optval 8, optval_end 16, optname 28, optlen 32.
// optname == deny: return 0. optname == pass: write pass_val to optval, set
// optlen 0. optname == chg: write chg_val to optval (optlen kept).
static uint32_t build(struct insn* p, int deny, int pass, int pass_val, int chg, int chg_val) {
  const struct insn t[] = {
      INSN(I_MOV_REG, 6, 1, 0, 0),    INSN(I_LDX_W, 2, 6, 28, 0),      INSN(I_JEQ_IMM, 2, 0, 16, deny),
      INSN(I_LDX_DW, 3, 6, 8, 0),     INSN(I_LDX_DW, 4, 6, 16, 0),     INSN(I_MOV_REG, 5, 3, 0, 0),
      INSN(I_ADD_IMM, 5, 0, 0, 4),    INSN(I_JGT_REG, 5, 4, 9, 0),     INSN(I_JEQ_IMM, 2, 0, 4, pass),
      INSN(I_JNE_IMM, 2, 0, 7, chg),  INSN(I_MOV_IMM, 5, 0, 0, chg_val), INSN(I_STX_W, 3, 5, 0, 0),
      INSN(I_JA, 0, 0, 4, 0),         INSN(I_MOV_IMM, 5, 0, 0, pass_val), INSN(I_STX_W, 3, 5, 0, 0),
      INSN(I_MOV_IMM, 5, 0, 0, 0),    INSN(I_STX_W, 6, 5, 32, 0),      INSN(I_MOV_IMM, 0, 0, 0, 1),
      INSN(I_EXIT, 0, 0, 0, 0),       INSN(I_MOV_IMM, 0, 0, 0, 0),     INSN(I_EXIT, 0, 0, 0, 0)};
  memcpy(p, t, sizeof(t));
  return NINSN(t);
}

// Like cg_enter for a cgroup2 that is already mounted.
static int cg_move(const char* name) {
  char path[128], procs[160], pid[16];
  snprintf(path, sizeof(path), "/tmp/cg/%s", name);
  if (mkdir(path, 0755) < 0) return -1;
  snprintf(procs, sizeof(procs), "%s/cgroup.procs", path);
  int f = open(procs, O_WRONLY);
  if (f < 0) return -1;
  snprintf(pid, sizeof(pid), "%d", getpid());
  if (write(f, pid, strlen(pid)) < 0) return -1;
  close(f);
  return open(path, O_RDONLY | O_DIRECTORY);
}

static int geti(int fd, int name, int* v) {
  socklen_t l = sizeof(*v);
  *v = -1;
  return getsockopt(fd, SOL_SOCKET, name, v, &l);
}

int main(void) {
  int cg = cg_enter("so");
  CHECK(cg >= 0, "cgroup");
  if (cg < 0) PARITY_DONE();
  int t = socket(AF_INET, SOCK_STREAM, 0), u = socket(AF_INET, SOCK_DGRAM, 0);
  CHECK(t >= 0 && u >= 0, "sockets");

  struct insn p[32];
  uint32_t n;
  // setsockopt: SO_KEEPALIVE denied; SO_REUSEADDR passes through with the program's
  // zeroed buffer ignored; SO_BROADCAST is forced to 1.
  n = build(p, SO_KEEPALIVE, SO_REUSEADDR, 0, SO_BROADCAST, 1);
  CHECK(load_attach(cg, PT_CGROUP_SOCKOPT, AT_SETSOCKOPT, p, n, 0) == 0, "setsockopt prog");
  // getsockopt: SO_KEEPALIVE denied; SO_REUSEADDR passes through (program writes 55
  // but sets optlen 0); SO_REUSEPORT is reported as 77.
  n = build(p, SO_KEEPALIVE, SO_REUSEADDR, 55, SO_REUSEPORT, 77);
  CHECK(load_attach(cg, PT_CGROUP_SOCKOPT, AT_GETSOCKOPT, p, n, 0) == 0, "getsockopt prog");
  if (parity_failed) PARITY_DONE();

  int one = 1, zero = 0, v;
  CHECK_ERRNO(setsockopt(t, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one)), EPERM);
  CHECK_ERRNO(geti(t, SO_KEEPALIVE, &v), EPERM);

  CHECK_OK(setsockopt(t, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)));
  CHECK_OK(geti(t, SO_REUSEADDR, &v));
  CHECK(v == 1, "optlen 0 uses the original: set 1, got %d", v);

  CHECK_OK(setsockopt(u, SOL_SOCKET, SO_BROADCAST, &zero, sizeof(zero)));
  CHECK_OK(geti(u, SO_BROADCAST, &v));
  CHECK(v == 1, "the program changed the value set: got %d", v);

  socklen_t l = sizeof(v);
  v = -1;
  CHECK_OK(getsockopt(t, SOL_SOCKET, SO_REUSEPORT, &v, &l));
  CHECK(v == 77 && l == 4, "the program changed the value returned: %d len %u", v, l);

  // A getsockopt program that sets optlen to -2, asked with a NULL optval: the kernel's copy-out to NULL
  // fails (EFAULT) and the program cannot clear that. Only the call's result is compared: Linux also
  // stores the -2 in *optlen, runsc does not.
  int cg2 = cg_move("so2");
  CHECK(cg2 >= 0, "second cgroup");
  if (cg2 < 0) PARITY_DONE();
  int s = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(s >= 0, "socket");
  const struct insn neg[] = {INSN(I_MOV_REG, 6, 1, 0, 0), INSN(I_MOV_IMM, 5, 0, 0, -2), INSN(I_STX_W, 6, 5, 32, 0),
                             INSN(I_MOV_IMM, 0, 0, 0, 1), INSN(I_EXIT, 0, 0, 0, 0)};
  CHECK(load_attach(cg2, PT_CGROUP_SOCKOPT, AT_GETSOCKOPT, neg, NINSN(neg), 0) == 0, "optlen -2 prog");
  if (parity_failed) PARITY_DONE();
  socklen_t optlen = sizeof(int);
  CHECK_ERRNO(getsockopt(s, SOL_SOCKET, SO_REUSEADDR, NULL, &optlen), EFAULT);
  // The sandbox is still there: a call on a socket of the first cgroup works.
  CHECK_OK(geti(t, SO_REUSEADDR, &v));
  PARITY_DONE();
}
