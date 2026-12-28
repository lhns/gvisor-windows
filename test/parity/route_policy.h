// Shared setup and probes for the policy-routing connect cases (ADR 0082). The container's
// default route is moved from table main to table 1002 so that connect() to 192.0.2.1 only
// works when a rule selects 1002, and connect() outcomes show what the rules do.
#ifndef ROUTE_POLICY_H
#define ROUTE_POLICY_H

#define _GNU_SOURCE

#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/wait.h>

#include "rtnl.h"

#define TBL 1002
#define TARGET "192.0.2.1"

static int rt;           // the cases' netlink socket
static int eth0_ifx;     // eth0 ifindex
static uint32_t eth0_ip;  // eth0's IPv4 address (network order)
static rroute defrt;     // the default route as the container had it, table main

// policy_find_default opens the socket and records eth0 and the default route of table main.
static void policy_find_default(void) {
  rt = rt_open();
  eth0_ifx = eth0_index();
  eth0_ip = eth0_ipv4();
  static rroute v[128];
  int n = route_dump(rt, AF_INET, v, 128), found = 0;
  for (int i = 0; i < n; i++)
    if (v[i].table == RT_TABLE_MAIN && v[i].dst_len == 0 && (v[i].seen & B(RTA_GATEWAY)) && v[i].type == RTN_UNICAST) {
      defrt = v[i];
      found = 1;
    }
  if (!found) {
    printf("no default route in main\n");
    exit(1);
  }
}

static void policy_setup(void) {
  policy_find_default();
  // Move it: add into TBL, then delete from main.
  rroute r = defrt;
  r.seen &= ~B(RTA_TABLE);
  route_table(&r, TBL);
  int e = route_add(rt, &r);
  if (e) { printf("add default to %d: %s\n", TBL, nl_errname(e)); exit(1); }
  e = route_del(rt, &defrt);
  if (e) { printf("del default from main: %s\n", nl_errname(e)); exit(1); }
}

typedef struct {
  int tcp;
  uint32_t mark;         // SO_MARK when nonzero
  int bind_dev;          // SO_BINDTODEVICE eth0
  int bind_addr;         // bind() to eth0's address, port 0 (no device binding)
  int fchown_uid;        // -1: none; else fchown(fd, uid, -1) after socket()
  int as_uid;            // -1: stay root; else a forked child does the work after setresuid
  const char *dst;       // default TARGET
  int family;            // default AF_INET
} copts;

static copts co(void) {
  copts o;
  memset(&o, 0, sizeof o);
  o.fchown_uid = -1;
  o.as_uid = -1;
  o.dst = TARGET;
  o.family = AF_INET;
  return o;
}

// do_connect returns 0 on success (TCP: EINPROGRESS counts) or -errno; 200 = wrong source address.
static int do_connect(const copts *o) {
  int s = socket(o->family, (o->tcp ? SOCK_STREAM : SOCK_DGRAM) | SOCK_NONBLOCK, 0);
  if (s < 0) return -errno;
  if (o->fchown_uid >= 0 && fchown(s, o->fchown_uid, -1) < 0) { int e = errno; close(s); return -e; }
  if (o->mark && setsockopt(s, SOL_SOCKET, SO_MARK, &o->mark, 4) < 0) { int e = errno; close(s); return -e; }
  if (o->bind_dev && setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "eth0", 5) < 0) { int e = errno; close(s); return -e; }
  if (o->bind_addr) {
    struct sockaddr_in b;
    memset(&b, 0, sizeof b);
    b.sin_family = AF_INET;
    b.sin_addr.s_addr = eth0_ip;
    if (bind(s, (void *)&b, sizeof b) < 0) { int e = errno; close(s); return -e; }
  }
  struct sockaddr_storage ss;
  socklen_t sl;
  memset(&ss, 0, sizeof ss);
  if (o->family == AF_INET6) {
    struct sockaddr_in6 *a = (void *)&ss;
    a->sin6_family = AF_INET6;
    a->sin6_port = htons(9);
    inet_pton(AF_INET6, o->dst, &a->sin6_addr);
    sl = sizeof *a;
  } else {
    struct sockaddr_in *a = (void *)&ss;
    a->sin_family = AF_INET;
    a->sin_port = htons(9);
    inet_pton(AF_INET, o->dst, &a->sin_addr);
    sl = sizeof *a;
  }
  int rc = 0;
  if (connect(s, (void *)&ss, sl) < 0 && errno != EINPROGRESS) rc = -errno;
  if (rc == 0 && !o->tcp && o->family == AF_INET) {
    struct sockaddr_in me;
    socklen_t ml = sizeof me;
    if (getsockname(s, (void *)&me, &ml) < 0 || me.sin_addr.s_addr != eth0_ip) rc = 200;
  }
  close(s);
  return rc;
}

static int try_connect(const copts *o) {
  if (o->as_uid < 0) return do_connect(o);
  pid_t p = fork();
  if (p == 0) {
    if (setresgid(o->as_uid, o->as_uid, o->as_uid) < 0 || setresuid(o->as_uid, o->as_uid, o->as_uid) < 0) _exit(255);
    int rc = do_connect(o);
    _exit(rc == 0 ? 0 : (rc < 0 ? -rc : rc));
  }
  int st;
  waitpid(p, &st, 0);
  if (!WIFEXITED(st)) return -EIO;
  return WEXITSTATUS(st) == 0 ? 0 : (WEXITSTATUS(st) == 200 ? 200 : -WEXITSTATUS(st));
}

// EXPECT_CONNECT(desc, opts, want): want is 0 or a positive errno.
#define EXPECT_CONNECT(desc, o, want)                                             \
  do {                                                                            \
    copts o_ = (o);                                                               \
    int got_ = try_connect(&o_);                                                  \
    int w_ = (want) ? -(want) : 0;                                                \
    CHECK(got_ == w_, "%s: got %s (%d), want %s", desc, nl_errname(got_), got_,   \
          nl_errname(w_));                                                        \
  } while (0)

static void rule_add_or_die(const rrule *r) {
  int e = RULE_ADD(rt, r);
  CHECK(e == 0, "NEWRULE prio %u table %u: %s", r->prio, r->table, nl_errname(e));
}
#endif
