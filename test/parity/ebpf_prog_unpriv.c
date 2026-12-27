#define _GNU_SOURCE
// PROG_LOAD without CAP_BPF and CAP_SYS_ADMIN (fork + setresuid): EPERM for
// SOCKET_FILTER and CGROUP_SKB too, with a log buffer left alone. Natively
// this is the unprivileged_bpf_disabled=2 default; the Sentry gives EPERM
// whatever the sysctl says.
// parity-runsc-flags: --ebpf
#include "ebpf.h"

RET_PROG(ret0, 0);
RET_PROG(ret1, 1);

static void child(void) {
  if (setresgid(1000, 1000, 1000) < 0 || setresuid(1000, 1000, 1000) < 0) {
    printf("setres[ug]id failed\n");
    _exit(2);
  }
  CHECK_ERRNO(load_t(PT_SOCKET_FILTER, 0, ret0, NINSN(ret0)), EPERM);
  CHECK_ERRNO(load_t(PT_CGROUP_SKB, 0, ret1, NINSN(ret1)), EPERM);
  CHECK_ERRNO(load_t(PT_CGROUP_SKB, AT_EGRESS, ret1, NINSN(ret1)), EPERM);
  CHECK_ERRNO(load_t(PT_CGROUP_SOCK, AT_SOCK_CREATE, ret1, NINSN(ret1)), EPERM);
  CHECK_ERRNO(load_t(PT_KPROBE, 0, ret0, NINSN(ret0)), EPERM);

  char log[256];
  memset(log, 'x', sizeof(log));
  struct pl o;
  memset(&o, 0, sizeof(o));
  o.type = PT_SOCKET_FILTER;
  o.log = log;
  o.log_level = 1;
  o.log_size = sizeof(log);
  CHECK_ERRNO(prog_load_ex(&o, ret0, NINSN(ret0), NULL), EPERM);
  CHECK(log[0] == 'x', "the log buffer was written");
  fflush(stdout);
  _exit(parity_failed ? 1 : 0);
}

int main(void) {
  if (sysctl_unpriv() == 0) SKIP("unprivileged_bpf_disabled is 0 here: unprivileged loads are allowed natively");
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) child();
  int status = 0;
  waitpid(pid, &status, 0);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "child status %#x", status);
  PARITY_DONE();
}
