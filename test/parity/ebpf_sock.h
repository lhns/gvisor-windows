// Helpers for the socket-layer eBPF parity cases (ADR 0079 M3 H3): a cgroup2
// child the process moves into, a counter map, and instruction macros.
#ifndef PARITY_EBPF_SOCK_H
#define PARITY_EBPF_SOCK_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/socket.h>

#include "ebpf.h"

#define I_LDX_W 0x61
#define I_STX_W 0x63
#define I_STX_H 0x6b
#define I_STX_DW 0x7b
#define I_JA 0x05
#define I_JEQ_IMM 0x15
#define I_JNE_IMM 0x55
#define I_JGT_REG 0x2d

enum {
  AT_INET6_BIND = 9,
  AT_UDP4_RECVMSG = 19,
  AT_INET4_GETSOCKNAME = 31,
};

// Mounts cgroup2, makes the child `name`, moves this process into it and
// returns the child's fd. Sockets created afterwards belong to it.
static int cg_enter(const char* name) {
  char path[128], procs[160], pid[16];
  mkdir("/tmp/cg", 0755);
  if (mount("cgroup2", "/tmp/cg", "cgroup2", 0, NULL) < 0) return -1;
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

// An array map of n u64 counters.
static int cnt_map(uint32_t n) { return map_create(T_ARRAY, 4, 8, n, 0); }
static uint64_t cnt_get(int fd, uint32_t i) {
  uint64_t v = ~0ull;
  map_lookup(fd, &i, &v);
  return v;
}

// 10 instructions: counter[idx]++ (clobbers r0-r5).
#define BUMP(mapfd, idx)                                                                         \
  INSN(I_ST_W, 10, 0, -4, (idx)), INSN(I_LD_IMM64, 1, 1, 0, (mapfd)), INSN(0, 0, 0, 0, 0),      \
      INSN(I_MOV_REG, 2, 10, 0, 0), INSN(I_ADD_IMM, 2, 0, 0, -4), INSN(I_CALL, 0, 0, 0, 1),       \
      INSN(I_JEQ_IMM, 0, 0, 3, 0), INSN(I_LDX_DW, 1, 0, 0, 0), INSN(I_ADD_IMM, 1, 0, 0, 1),      \
      INSN(I_STX_DW, 0, 1, 0, 0)

// Loads a program of the type for the attach type and attaches it to the
// cgroup (flags 0); returns 0 or -1.
static int load_attach(int cg, uint32_t type, uint32_t atype, const struct insn* insns, uint32_t n,
                       uint32_t flags) {
  int p = load_t(type, atype, insns, n);
  if (p < 0) {
    printf("load of type %u attach %u failed: errno %d\n", type, atype, errno);
    return -1;
  }
  if (prog_attach(cg, p, atype, flags) < 0) {
    printf("attach of type %u attach %u failed: errno %d\n", type, atype, errno);
    return -1;
  }
  return 0;
}

static struct sockaddr_in lo4(uint16_t port_host) {
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_port = htons(port_host);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  return a;
}

#endif
