// Helpers for the CGROUP_SKB hook cases (ADR 0079 M3, H2): a cgroup2 mount, a
// counting program keyed by get_socket_uid, and small socket helpers.
#ifndef PARITY_EBPF_SKB_H
#define PARITY_EBPF_SKB_H

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include "ebpf.h"

#define CG_ROOT "/tmp/cg"

// What the counting program keeps per uid.
struct cnt {
  uint64_t bytes;   // sum of skb->len
  uint64_t pkts;    // packets
  uint64_t cookie;  // bpf_get_socket_cookie of the last packet
  uint32_t mark;    // skb->mark of the last packet
  uint32_t pad;
};

static int cg_mount(void) {
  mkdir(CG_ROOT, 0755);
  return mount("cgroup2", CG_ROOT, "cgroup2", 0, NULL);
}

// Creates CG_ROOT/<rel> and returns its fd.
static int cg_make(const char* rel) {
  char p[256];
  snprintf(p, sizeof(p), CG_ROOT "/%s", rel);
  if (mkdir(p, 0755) < 0) return -1;
  return open(p, O_RDONLY | O_DIRECTORY);
}

// Moves the calling process into CG_ROOT/<rel>.
static int cg_join(const char* rel) {
  char p[256], pid[32];
  snprintf(p, sizeof(p), CG_ROOT "/%s/cgroup.procs", rel);
  int fd = open(p, O_WRONLY);
  if (fd < 0) return -1;
  int n = snprintf(pid, sizeof(pid), "%d", (int)getpid());
  int r = write(fd, pid, n) == n ? 0 : -1;
  close(fd);
  return r;
}

// A hash map uid -> struct cnt with the given uids present and zeroed.
static int cnt_map(const uint32_t* uids, int n) {
  int m = map_create(T_HASH, 4, sizeof(struct cnt), 16, 0);
  struct cnt z;
  memset(&z, 0, sizeof(z));
  for (int i = 0; m >= 0 && i < n; i++) map_update(m, &uids[i], &z, 0);
  return m;
}

// The counting CGROUP_SKB program: for the packet's socket uid, bytes += len,
// pkts++, remembers the mark and the socket cookie; always allows.
static int cnt_prog(int map_fd) {
  struct insn p[] = {
      INSN(I_MOV_REG, 6, 1, 0, 0),         // r6 = ctx
      INSN(I_CALL, 0, 0, 0, 47),           // r0 = bpf_get_socket_uid(ctx)
      INSN(0x63, 10, 0, -4, 0),            // *(u32*)(fp-4) = r0
      INSN(I_LD_IMM64, 1, 1, 0, map_fd),   // r1 = map
      INSN(0, 0, 0, 0, 0),
      INSN(I_MOV_REG, 2, 10, 0, 0),        // r2 = fp
      INSN(I_ADD_IMM, 2, 0, 0, -4),        // r2 = &key
      INSN(I_CALL, 0, 0, 0, 1),            // r0 = bpf_map_lookup_elem
      INSN(0x15, 0, 0, 13, 0),             // if r0 == 0 goto out
      INSN(I_MOV_REG, 7, 0, 0, 0),         // r7 = value
      INSN(0x61, 1, 6, 0, 0),              // r1 = skb->len
      INSN(I_LDX_DW, 2, 7, 0, 0),          // r2 = value->bytes
      INSN(0x0f, 2, 1, 0, 0),              // r2 += r1
      INSN(0x7b, 7, 2, 0, 0),              // value->bytes = r2
      INSN(I_LDX_DW, 2, 7, 8, 0),          // r2 = value->pkts
      INSN(I_ADD_IMM, 2, 0, 0, 1),         // r2++
      INSN(0x7b, 7, 2, 8, 0),              // value->pkts = r2
      INSN(0x61, 1, 6, 8, 0),              // r1 = skb->mark
      INSN(0x63, 7, 1, 24, 0),             // value->mark = r1
      INSN(I_MOV_REG, 1, 6, 0, 0),         // r1 = ctx
      INSN(I_CALL, 0, 0, 0, 46),           // r0 = bpf_get_socket_cookie(ctx)
      INSN(0x7b, 7, 0, 16, 0),             // value->cookie = r0
      INSN(I_MOV_IMM, 0, 0, 0, 1),         // out: r0 = 1
      INSN(I_EXIT, 0, 0, 0, 0),
  };
  return load_t(PT_CGROUP_SKB, 0, p, NINSN(p));
}

RET_PROG(skb_allow_all, 1);
RET_PROG(skb_deny_all, 0);

static struct cnt cnt_get(int map_fd, uint32_t uid) {
  struct cnt c;
  memset(&c, 0, sizeof(c));
  map_lookup(map_fd, &uid, &c);
  return c;
}

static struct sockaddr_in lo_addr(int fd) {
  struct sockaddr_in sa;
  socklen_t l = sizeof(sa);
  memset(&sa, 0, sizeof(sa));
  getsockname(fd, (struct sockaddr*)&sa, &l);
  return sa;
}

// A UDP socket bound to 127.0.0.1 on an ephemeral port.
static int udp_bound(void) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (s < 0 || bind(s, (struct sockaddr*)&sa, sizeof(sa)) < 0) return -1;
  return s;
}

// Waits up to ms for fd to be readable (or writable with POLLOUT).
static int wait_fd(int fd, short ev, int ms) {
  struct pollfd p = {.fd = fd, .events = ev};
  return poll(&p, 1, ms) > 0 && (p.revents & ev);
}

// Runs fn in a child; returns its exit status (or -1).
static int in_child(int (*fn)(void)) {
  pid_t pid = fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    fflush(stdout);
    _exit(fn());
  }
  int st = 0;
  if (waitpid(pid, &st, 0) < 0) return -1;
  return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

#endif
