#define _GNU_SOURCE
// BPF_PROG_LOAD through the verifier: accepted programs of several types and
// the expected_attach_type rules, rejected ones (EACCES for a stack read out
// of bounds, EINVAL for an unknown helper) with a log, the log attributes and
// ENOSPC, attribute errors, map fds in programs and OBJ_GET_INFO map_ids,
// pin and get of a program, and the capabilities per program type.
// parity-runsc-flags: --ebpf
#include <sys/syscall.h>

#include "ebpf.h"

RET_PROG(ret0, 0);
RET_PROG(ret1, 1);
static const struct insn stack_oob[] = {INSN(I_LDX_DW, 0, 10, 8, 0), INSN(I_EXIT, 0, 0, 0, 0)};
static const struct insn bad_helper[] = {INSN(I_CALL, 0, 0, 0, 9999), INSN(I_MOV_IMM, 0, 0, 0, 0),
                                         INSN(I_EXIT, 0, 0, 0, 0)};

// r1 = map fd a; r3 = map fd b; r4 = map fd a; r0 = lookup(r1, &key); r0 = 0.
static void map_prog(struct insn* p, int a, int b) {
  struct insn t[] = {
      INSN(I_LD_IMM64, 1, 1, 0, a),       INSN(0, 0, 0, 0, 0), INSN(I_LD_IMM64, 3, 1, 0, b),
      INSN(0, 0, 0, 0, 0),                INSN(I_LD_IMM64, 4, 1, 0, a),            INSN(0, 0, 0, 0, 0),
      INSN(I_ST_W, 10, 0, -4, 0),         INSN(I_MOV_REG, 2, 10, 0, 0),            INSN(I_ADD_IMM, 2, 0, 0, -4),
      INSN(I_CALL, 0, 0, 0, 1),           INSN(I_MOV_IMM, 0, 0, 0, 0),             INSN(I_EXIT, 0, 0, 0, 0),
  };
  memcpy(p, t, sizeof(t));
}
#define MAP_PROG_N 12

static void test_accept(void) {
  // A small socket filter with a log: the summary line, and log_true_size.
  char log[4096];
  struct pl o;
  struct attr a;
  memset(&o, 0, sizeof(o));
  memset(log, 0, sizeof(log));
  o.type = PT_SOCKET_FILTER;
  o.name = "prog.a_1";
  o.kern_version = 1234;  // ignored
  o.log = log;
  o.log_level = 1;
  o.log_size = sizeof(log);
  o.attr_size = 192;
  int fd = prog_load_ex(&o, ret0, NINSN(ret0), &a);
  CHECK(fd >= 0, "socket filter loads");
  if (fd < 0) return;
  CHECK(strstr(log, "processed 2 insns") != NULL, "log: '%s'", log);
  CHECK(g32(a.b, PL_TRUE_SIZE_OFF) == strlen(log) + 1, "log_true_size %u, log %zu", g32(a.b, PL_TRUE_SIZE_OFF), strlen(log));
  char info[PROG_INFO_LEN];
  CHECK_OK(prog_info(fd, info));
  CHECK(g32(info, 0) == PT_SOCKET_FILTER, "type");
  CHECK(g32(info, 20) == 16, "xlated_prog_len %u", g32(info, 20));
  CHECK(g32(info, 52) == 0, "nr_map_ids %u", g32(info, 52));
  CHECK(g32(info, 216) == 2, "verified_insns %u", g32(info, 216));
  CHECK(strcmp(info + 64, "prog.a_1") == 0, "name '%s'", info + 64);
  close(fd);

  // Types without an expected attach type.
  static const uint32_t plain[] = {PT_KPROBE, PT_SCHED_CLS, PT_SCHED_ACT, PT_TRACEPOINT, PT_XDP, PT_SOCKET_FILTER};
  for (unsigned i = 0; i < sizeof(plain) / sizeof(plain[0]); i++) {
    int f = load_t(plain[i], 0, ret0, NINSN(ret0));
    CHECK(f >= 0, "type %u loads", plain[i]);
    if (f >= 0) close(f);
  }

  // expected_attach_type per type (bpf_prog_load_check_attach).
  struct {
    uint32_t type, expected;
    int ok;
  } cases[] = {
      {PT_CGROUP_SKB, 0, 1},         {PT_CGROUP_SKB, AT_INGRESS, 1},     {PT_CGROUP_SKB, AT_EGRESS, 1},
      {PT_CGROUP_SKB, 99, 0},        {PT_CGROUP_SKB, AT_SOCK_CREATE, 0}, {PT_CGROUP_SOCK, 0, 1},
      {PT_CGROUP_SOCK, AT_SOCK_CREATE, 1}, {PT_CGROUP_SOCK, AT_SOCK_RELEASE, 1}, {PT_CGROUP_SOCK, AT_INET4_BIND, 0},
      {PT_CGROUP_SOCK_ADDR, 0, 0},   {PT_CGROUP_SOCK_ADDR, AT_INET4_CONNECT, 1}, {PT_CGROUP_SOCK_ADDR, AT_UDP4_SENDMSG, 1},
      {PT_CGROUP_SOCK_ADDR, 99, 0},  {PT_CGROUP_SOCKOPT, 0, 0},          {PT_CGROUP_SOCKOPT, AT_GETSOCKOPT, 1},
      {PT_CGROUP_SOCKOPT, AT_SETSOCKOPT, 1},
  };
  for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    int f = load_t(cases[i].type, cases[i].expected, ret1, NINSN(ret1));
    if (cases[i].ok) {
      CHECK(f >= 0, "type %u expected %u loads", cases[i].type, cases[i].expected);
      if (f >= 0) close(f);
    } else {
      CHECK(f == -1 && errno == EINVAL, "type %u expected %u: %d errno %d", cases[i].type, cases[i].expected, f, errno);
      if (f >= 0) close(f);
    }
  }
}

static void test_reject_and_log(void) {
  char log[4096];
  struct pl o;
  memset(&o, 0, sizeof(o));
  o.type = PT_SOCKET_FILTER;
  o.log = log;
  o.log_level = 1;
  o.log_size = sizeof(log);

  memset(log, 0, sizeof(log));
  CHECK_ERRNO(prog_load_ex(&o, stack_oob, NINSN(stack_oob), NULL), EACCES);
  CHECK(strlen(log) > 0, "log of the stack read is empty");
  memset(log, 0, sizeof(log));
  CHECK_ERRNO(prog_load_ex(&o, bad_helper, NINSN(bad_helper), NULL), EINVAL);
  CHECK(strlen(log) > 0, "log of the unknown helper is empty");

  // No log: the same errnos.
  struct pl q;
  memset(&q, 0, sizeof(q));
  q.type = PT_SOCKET_FILTER;
  CHECK_ERRNO(prog_load_ex(&q, stack_oob, NINSN(stack_oob), NULL), EACCES);
  CHECK_ERRNO(prog_load_ex(&q, bad_helper, NINSN(bad_helper), NULL), EINVAL);

  // The full log of a good program, then a buffer too small for it: ENOSPC
  // also for a program that verified, and for one that is rejected.
  struct attr a;
  struct pl big;
  memset(&big, 0, sizeof(big));
  big.type = PT_SOCKET_FILTER;
  big.log = log;
  big.log_level = 1;
  big.log_size = sizeof(log);
  big.attr_size = 192;
  memset(log, 0, sizeof(log));
  int fd = prog_load_ex(&big, ret0, NINSN(ret0), &a);
  CHECK(fd >= 0, "load for the full log");
  if (fd >= 0) close(fd);
  uint32_t full = (uint32_t)strlen(log) + 1;

  char small[8];
  struct pl s;
  memset(&s, 0, sizeof(s));
  s.type = PT_SOCKET_FILTER;
  s.log = small;
  s.log_level = 1;
  s.log_size = sizeof(small);
  s.attr_size = 192;
  CHECK_ERRNO(prog_load_ex(&s, ret0, NINSN(ret0), &a), ENOSPC);
  CHECK(g32(a.b, PL_TRUE_SIZE_OFF) == full, "log_true_size %u, want %u", g32(a.b, PL_TRUE_SIZE_OFF), full);
  CHECK_ERRNO(prog_load_ex(&s, stack_oob, NINSN(stack_oob), NULL), ENOSPC);

  // Log attributes.
  struct pl l;
  memset(&l, 0, sizeof(l));
  l.type = PT_SOCKET_FILTER;
  l.log_level = 1;  // a level without a buffer is fine
  fd = prog_load_ex(&l, ret0, NINSN(ret0), NULL);
  CHECK(fd >= 0, "level without buffer");
  if (fd >= 0) close(fd);
  l.log = log;  // a buffer without a level
  l.log_level = 0;
  l.log_size = sizeof(log);
  CHECK_ERRNO(prog_load_ex(&l, ret0, NINSN(ret0), NULL), EINVAL);
  l.log_level = 1;  // a buffer without a size
  l.log_size = 0;
  CHECK_ERRNO(prog_load_ex(&l, ret0, NINSN(ret0), NULL), EINVAL);
  l.log_level = 32;  // an unknown level bit
  l.log_size = sizeof(log);
  CHECK_ERRNO(prog_load_ex(&l, ret0, NINSN(ret0), NULL), EINVAL);
}

static void test_attr_errors(void) {
  struct pl o;
  memset(&o, 0, sizeof(o));
  o.type = PT_SOCKET_FILTER;
  o.flags = 1u << 20;
  CHECK_ERRNO(prog_load_ex(&o, ret0, NINSN(ret0), NULL), EINVAL);
  o.flags = 0;
  CHECK_ERRNO(prog_load_ex(&o, ret0, 0, NULL), E2BIG);
  CHECK_ERRNO(prog_load_ex(&o, ret0, 1000001, NULL), E2BIG);
  o.name = "a b";
  CHECK_ERRNO(prog_load_ex(&o, ret0, NINSN(ret0), NULL), EINVAL);
  o.name = NULL;
  o.no_license = 1;
  CHECK_ERRNO(prog_load_ex(&o, ret0, NINSN(ret0), NULL), EFAULT);
  o.no_license = 0;
  static const struct insn* null_insns = NULL;
  CHECK_ERRNO(prog_load_ex(&o, null_insns, 2, NULL), EFAULT);
  o.attach_btf_id = 1;
  CHECK_ERRNO(prog_load_ex(&o, ret0, NINSN(ret0), NULL), EINVAL);
  o.attach_btf_id = 0;

  // func_info needs a BTF fd, and there is no way to make one.
  o.func_info_cnt = 1;
  o.prog_btf_fd = 9999;
  CHECK_ERRNO(prog_load_ex(&o, ret0, NINSN(ret0), NULL), EBADF);
  int nul = open("/dev/null", O_RDONLY);
  o.prog_btf_fd = nul;
  CHECK_ERRNO(prog_load_ex(&o, ret0, NINSN(ret0), NULL), EINVAL);

  // Map fds in programs: a bad fd, a fd that is not a map.
  struct insn mp[MAP_PROG_N];
  map_prog(mp, 9999, 9999);
  CHECK_ERRNO(load_t(PT_SOCKET_FILTER, 0, mp, MAP_PROG_N), EBADF);
  map_prog(mp, nul, nul);
  CHECK_ERRNO(load_t(PT_SOCKET_FILTER, 0, mp, MAP_PROG_N), EINVAL);
  close(nul);
}

static void test_maps_pin(void) {
  int m1 = map_create(T_ARRAY, 4, 8, 1, 0);
  int m2 = map_create(T_ARRAY, 4, 4, 1, 0);
  CHECK(m1 >= 0 && m2 >= 0, "map creates");
  if (m1 < 0 || m2 < 0) return;
  struct insn mp[MAP_PROG_N];
  map_prog(mp, m1, m2);
  struct pl o;
  memset(&o, 0, sizeof(o));
  o.type = PT_SOCKET_FILTER;
  o.name = "uses.maps";
  int p = prog_load_ex(&o, mp, MAP_PROG_N, NULL);
  CHECK(p >= 0, "a program with maps loads");
  if (p < 0) return;

  // nr_map_ids counts each map once, in order of first use; the ids are
  // copied up to the room the caller gave.
  uint32_t want1 = map_id(m1), want2 = map_id(m2);
  close(m1);
  close(m2);  // the program keeps its maps
  char info[PROG_INFO_LEN];
  uint32_t ids[4] = {0, 0, 0, 0};
  memset(info, 0, sizeof(info));
  uint32_t room = 4;
  memcpy(info + 52, &room, 4);
  uint64_t ptr = (uintptr_t)ids;
  memcpy(info + 56, &ptr, 8);
  CHECK_OK(obj_info(p, info, sizeof(info)));
  CHECK(g32(info, 52) == 2, "nr_map_ids %u", g32(info, 52));
  CHECK(ids[0] == want1 && ids[1] == want2 && ids[2] == 0, "map_ids %u %u %u, want %u %u", ids[0], ids[1], ids[2], want1, want2);
  memset(info, 0, sizeof(info));
  CHECK_OK(obj_info(p, info, sizeof(info)));
  CHECK(g32(info, 52) == 2, "nr_map_ids without room %u", g32(info, 52));
  CHECK(strcmp(info + 64, "uses.maps") == 0, "name");

  // Pin it, drop the fd, get it back.
  CHECK_OK(mount_bpffs("/tmp/pl"));
  CHECK_OK(obj_pin(p, "/tmp/pl/p"));
  uint32_t id = prog_id(p);
  close(p);
  int g = (int)obj_get("/tmp/pl/p", 0);
  CHECK(g >= 0, "obj_get of the pinned program");
  if (g >= 0) {
    CHECK(prog_id(g) == id && id != 0, "same program: %u %u", prog_id(g), id);
    memset(info, 0, sizeof(info));
    CHECK_OK(obj_info(g, info, sizeof(info)));
    CHECK(g32(info, 52) == 2 && g32(info, 0) == PT_SOCKET_FILTER, "pinned program's info");
    close(g);
  }
}

// capset: keep only the given capabilities (effective and permitted).
struct cap_hdr {
  uint32_t version;
  int pid;
};
struct cap_data {
  uint32_t effective, permitted, inheritable;
};
#define CAP_NET_ADMIN_ 12
#define CAP_SYS_ADMIN_ 21
#define CAP_PERFMON_ 38
#define CAP_BPF_ 39
static int keep_caps(const int* caps, int n) {
  struct cap_hdr h = {0x20080522, 0};
  struct cap_data d[2];
  memset(d, 0, sizeof(d));
  for (int i = 0; i < n; i++) {
    d[caps[i] / 32].effective |= 1u << (caps[i] % 32);
    d[caps[i] / 32].permitted |= 1u << (caps[i] % 32);
  }
  return (int)syscall(SYS_capset, &h, d);
}

// Loads one program of each privileged type and reports which succeeded, as a
// bit per entry of types[].
static const struct {
  uint32_t type, expected;
} cap_types[] = {
    {PT_SOCKET_FILTER, 0},       {PT_CGROUP_SKB, 0},        {PT_CGROUP_SOCK, AT_SOCK_CREATE},
    {PT_CGROUP_SOCK_ADDR, AT_INET4_CONNECT}, {PT_CGROUP_SOCKOPT, AT_GETSOCKOPT}, {PT_SCHED_CLS, 0},
    {PT_XDP, 0},                 {PT_KPROBE, 0},           {PT_TRACEPOINT, 0},
};
#define NCAP_TYPES 9

static unsigned load_mask(void) {
  unsigned m = 0;
  for (int i = 0; i < NCAP_TYPES; i++) {
    int f = load_t(cap_types[i].type, cap_types[i].expected, ret1, NINSN(ret1));
    if (f >= 0) {
      m |= 1u << i;
      close(f);
    } else if (errno != EPERM) {
      printf("type %u: errno %d, want EPERM\n", cap_types[i].type, errno);
      m |= 1u << 31;
    }
  }
  return m;
}

// Bits: 0 socket filter, 1 cgroup skb, 2 cgroup sock, 3 sock addr, 4 sockopt,
// 5 sched cls, 6 xdp, 7 kprobe, 8 tracepoint.
#define BASIC 0x003u   // CAP_BPF alone
#define NET 0x07fu     // + the CAP_NET_ADMIN types
#define PERF 0x183u    // + the CAP_PERFMON types
#define ALLT 0x1ffu

static void caps_child(const int* caps, int n, unsigned want, const char* what) {
  pid_t pid = fork();
  if (pid == 0) {
    if (keep_caps(caps, n) < 0) {
      printf("capset failed: %s\n", strerror(errno));
      _exit(2);
    }
    unsigned got = load_mask();
    if (got != want) {
      printf("FAIL %s: loaded mask %#x, want %#x\n", what, got, want);
      _exit(1);
    }
    _exit(0);
  }
  int status = 0;
  waitpid(pid, &status, 0);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "%s: child status %#x", what, status);
}

static void test_caps(void) {
  fflush(stdout);
  int bpf_only[] = {CAP_BPF_};
  caps_child(bpf_only, 1, BASIC, "CAP_BPF");
  int bpf_net[] = {CAP_BPF_, CAP_NET_ADMIN_};
  caps_child(bpf_net, 2, NET, "CAP_BPF+CAP_NET_ADMIN");
  int bpf_perf[] = {CAP_BPF_, CAP_PERFMON_};
  caps_child(bpf_perf, 2, PERF, "CAP_BPF+CAP_PERFMON");
  int all3[] = {CAP_BPF_, CAP_NET_ADMIN_, CAP_PERFMON_};
  caps_child(all3, 3, ALLT, "CAP_BPF+NET_ADMIN+PERFMON");
  int sysadmin[] = {CAP_SYS_ADMIN_};
  caps_child(sysadmin, 1, ALLT, "CAP_SYS_ADMIN");
  if (sysctl_unpriv() != 0) {
    int net_perf[] = {CAP_NET_ADMIN_, CAP_PERFMON_};
    caps_child(net_perf, 2, 0, "no CAP_BPF");
  }
}

int main(void) {
  test_accept();
  test_reject_and_log();
  test_attr_errors();
  test_maps_pin();
  test_caps();
  PARITY_DONE();
}
