#define _GNU_SOURCE
// CGROUP_SOCK programs (BPF_CGROUP_INET_SOCK_CREATE / _RELEASE) on a fresh
// cgroup2 child the process moved into: a create program that denies one
// family/type pair gives EPERM from socket(2) for that pair only; another
// sets the writable bpf_sock fields (mark, bound_dev_if) which the socket
// then has; the release program runs once per released inet socket.
// parity-runsc-flags: --ebpf --in-sandbox-cgroup=v2
#include "ebpf_sock.h"

int main(void) {
  int cg = cg_enter("sc");
  CHECK(cg >= 0, "cgroup");
  if (cg < 0) PARITY_DONE();
  int cnt = cnt_map(2);
  CHECK(cnt >= 0, "counter map");

  // Deny AF_INET + SOCK_DGRAM: ctx->type at 8, ctx->family at 4.
  const struct insn deny[] = {
      INSN(I_LDX_W, 2, 1, 8, 0), INSN(I_JNE_IMM, 2, 0, 4, SOCK_DGRAM), INSN(I_LDX_W, 2, 1, 4, 0),
      INSN(I_JNE_IMM, 2, 0, 2, AF_INET), INSN(I_MOV_IMM, 0, 0, 0, 0), INSN(I_EXIT, 0, 0, 0, 0),
      INSN(I_MOV_IMM, 0, 0, 0, 1), INSN(I_EXIT, 0, 0, 0, 0)};
  // AF_INET + SOCK_STREAM: mark = 0x55 (offset 16), bound_dev_if = 1 (offset 0).
  const struct insn fields[] = {
      INSN(I_LDX_W, 2, 1, 8, 0), INSN(I_JNE_IMM, 2, 0, 6, SOCK_STREAM), INSN(I_LDX_W, 2, 1, 4, 0),
      INSN(I_JNE_IMM, 2, 0, 4, AF_INET), INSN(I_MOV_IMM, 2, 0, 0, 0x55), INSN(I_STX_W, 1, 2, 16, 0),
      INSN(I_MOV_IMM, 2, 0, 0, 1), INSN(I_STX_W, 1, 2, 0, 0), INSN(I_MOV_IMM, 0, 0, 0, 1),
      INSN(I_EXIT, 0, 0, 0, 0)};
  const struct insn release[] = {BUMP(cnt, 0), INSN(I_MOV_IMM, 0, 0, 0, 1), INSN(I_EXIT, 0, 0, 0, 0)};
  CHECK(load_attach(cg, PT_CGROUP_SOCK, AT_SOCK_CREATE, deny, NINSN(deny), F_ALLOW_MULTI) == 0, "deny prog");
  CHECK(load_attach(cg, PT_CGROUP_SOCK, AT_SOCK_CREATE, fields, NINSN(fields), F_ALLOW_MULTI) == 0, "fields prog");
  CHECK(load_attach(cg, PT_CGROUP_SOCK, AT_SOCK_RELEASE, release, NINSN(release), 0) == 0, "release prog");
  if (parity_failed) PARITY_DONE();

  // The denied pair gives EPERM; the other pairs work.
  CHECK_ERRNO(socket(AF_INET, SOCK_DGRAM, 0), EPERM);
  CHECK_ERRNO(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP), EPERM);
  int u6 = socket(AF_INET6, SOCK_DGRAM, 0);
  CHECK(u6 >= 0, "AF_INET6 SOCK_DGRAM is allowed");
  int t4 = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(t4 >= 0, "AF_INET SOCK_STREAM is allowed");

  // The writable fields: the stream socket has the mark and the device.
  if (t4 >= 0) {
    uint32_t mark = 0;
    socklen_t ml = sizeof(mark);
    CHECK_OK(getsockopt(t4, SOL_SOCKET, SO_MARK, &mark, &ml));
    CHECK(mark == 0x55, "mark %#x, want 0x55", mark);
    char dev[16] = {0};
    socklen_t dl = sizeof(dev);
    CHECK_OK(getsockopt(t4, SOL_SOCKET, SO_BINDTODEVICE, dev, &dl));
    CHECK(strcmp(dev, "lo") == 0, "bound device '%s', want lo", dev);
  }
  if (u6 >= 0) {
    uint32_t mark = 1;
    socklen_t ml = sizeof(mark);
    CHECK_OK(getsockopt(u6, SOL_SOCKET, SO_MARK, &mark, &ml));
    CHECK(mark == 0, "the other pair keeps mark 0, got %#x", mark);
  }

  // The release program runs when an inet socket is closed, and not for a
  // socket whose creation was denied.
  CHECK(cnt_get(cnt, 0) == 0, "no release yet: %llu", (unsigned long long)cnt_get(cnt, 0));
  if (u6 >= 0) close(u6);
  CHECK(cnt_get(cnt, 0) == 1, "one release: %llu", (unsigned long long)cnt_get(cnt, 0));
  if (t4 >= 0) close(t4);
  CHECK(cnt_get(cnt, 0) == 2, "two releases: %llu", (unsigned long long)cnt_get(cnt, 0));
  int d = socket(AF_INET, SOCK_DGRAM, 0);
  CHECK(d < 0, "still denied");
  CHECK(cnt_get(cnt, 0) == 2, "a denied create is not released: %llu", (unsigned long long)cnt_get(cnt, 0));
  PARITY_DONE();
}
