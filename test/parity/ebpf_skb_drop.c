#define _GNU_SOURCE
// CGROUP_SKB verdicts (ADR 0079 M3): a program returning 0 drops the packet.
//  - ingress: a UDP datagram is not delivered (the sender still succeeds); a
//    TCP SYN to a listener in the cgroup is dropped, the connection does not
//    complete, nothing is accepted; data to an established socket in the
//    cgroup is not delivered;
//  - egress: UDP sendto fails with EPERM (ip_finish_output returns the
//    program's -EPERM); a TCP SYN dropped on the way out is not an error for
//    connect(2), which stays in progress and never completes.
// Sockets outside the cgroup are not affected.
// parity-runsc-flags: --ebpf --in-sandbox-cgroup=v2
#include "ebpf_skb.h"

static struct sockaddr_in loopback_any(void) {
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  return sa;
}

static int tcp_listener(void) {
  struct sockaddr_in sa = loopback_any();
  int l = socket(AF_INET, SOCK_STREAM, 0);
  if (l < 0 || bind(l, (struct sockaddr*)&sa, sizeof(sa)) < 0 || listen(l, 4) < 0) return -1;
  return l;
}

// Ingress drop, UDP: the receiver is in the cgroup, the sender is not.
static int ingress_udp(void) {
  int r = udp_bound();  // made in the cgroup (the child moved first)
  if (r < 0) return 1;
  struct sockaddr_in to = lo_addr(r);
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  char b[16] = "hello";
  if (sendto(s, b, 5, 0, (struct sockaddr*)&to, sizeof(to)) != 5) return 2;
  if (wait_fd(r, POLLIN, 500)) return 3;
  if (recv(r, b, sizeof(b), MSG_DONTWAIT) != -1 || errno != EAGAIN) return 4;
  return 0;
}

// Ingress drop, TCP: a listener in the cgroup never sees the SYN.
static int ingress_tcp_syn(void) {
  int l = tcp_listener();
  if (l < 0) return 1;
  struct sockaddr_in sa = lo_addr(l);
  int c = socket(AF_INET, SOCK_STREAM, 0);
  fcntl(c, F_SETFL, O_NONBLOCK);
  if (connect(c, (struct sockaddr*)&sa, sizeof(sa)) != -1 || errno != EINPROGRESS) return 2;
  if (wait_fd(c, POLLOUT, 500)) return 3;
  if (wait_fd(l, POLLIN, 100)) return 4;
  int one = 0;
  socklen_t ol = sizeof(one);
  getsockopt(c, SOL_SOCKET, SO_ERROR, &one, &ol);
  return one == 0 ? 0 : 5;
}

// Ingress drop, TCP data: the connection is made while no program is attached
// (the parent attaches it afterwards through the pipe handshake), then data to
// the receiver is dropped.
static int sync_pipe[2][2];

static int ingress_tcp_data(void) {
  int l = tcp_listener();
  if (l < 0) return 1;
  struct sockaddr_in sa = lo_addr(l);
  int c = socket(AF_INET, SOCK_STREAM, 0);
  if (connect(c, (struct sockaddr*)&sa, sizeof(sa)) < 0) return 2;
  int a = accept(l, NULL, NULL);
  if (a < 0) return 3;
  // Connected. Tell the parent to attach the dropping program, wait for it.
  char x = 'x';
  if (write(sync_pipe[0][1], &x, 1) != 1) return 4;
  if (read(sync_pipe[1][0], &x, 1) != 1) return 5;
  char b[16] = "payload";
  if (write(c, b, 7) != 7) return 6;
  if (wait_fd(a, POLLIN, 500)) return 7;
  return 0;
}

// Egress drop, UDP: sendto fails with EPERM, nothing arrives.
static int egress_udp(void) {
  int r = udp_bound(), s = socket(AF_INET, SOCK_DGRAM, 0);
  if (r < 0 || s < 0) return 1;
  struct sockaddr_in to = lo_addr(r);
  char b[16] = "hello";
  errno = 0;
  if (sendto(s, b, 5, 0, (struct sockaddr*)&to, sizeof(to)) != -1 || errno != EPERM) return 2;
  if (wait_fd(r, POLLIN, 300)) return 3;
  return 0;
}

// Egress drop, TCP: the SYN never leaves; connect(2) stays in progress.
static int egress_tcp(void) {
  int l = tcp_listener();
  if (l < 0) return 1;
  struct sockaddr_in sa = lo_addr(l);
  int c = socket(AF_INET, SOCK_STREAM, 0);
  fcntl(c, F_SETFL, O_NONBLOCK);
  if (connect(c, (struct sockaddr*)&sa, sizeof(sa)) != -1 || errno != EINPROGRESS) return 2;
  if (wait_fd(c, POLLOUT, 500)) return 3;
  if (wait_fd(l, POLLIN, 100)) return 4;
  return 0;
}

static int g_cg_fd;
static const char* g_cg_name;

// A fresh cgroup g_cg_name with the program attached at atype, then fn in a
// child that has moved into it (sockets are made in the cgroup).
static int scenario(const char* name, int prog, uint32_t atype, int (*fn)(void), int attach_first) {
  int cg = cg_make(name);
  if (cg < 0) return -100;
  if (attach_first && prog_attach(cg, prog, atype, 0) < 0) return -101;
  g_cg_fd = cg;
  g_cg_name = name;
  pid_t pid = fork();
  if (pid < 0) return -102;
  if (pid == 0) {
    if (cg_join(name) < 0) _exit(90);
    fflush(stdout);
    _exit(fn());
  }
  if (!attach_first) {
    // Wait until the child has a connection, then attach.
    char x;
    if (!wait_fd(sync_pipe[0][0], POLLIN, 10000)) {
      waitpid(pid, NULL, 0);
      return -108;
    }
    if (read(sync_pipe[0][0], &x, 1) != 1) return -103;
    if (prog_attach(cg, prog, atype, 0) < 0) return -104;
    if (write(sync_pipe[1][1], &x, 1) != 1) return -105;
  }
  int st = 0;
  if (waitpid(pid, &st, 0) < 0) return -106;
  return WIFEXITED(st) ? WEXITSTATUS(st) : -107;
}

int main(void) {
  CHECK_OK(cg_mount());
  CHECK_OK(pipe(sync_pipe[0]));
  CHECK_OK(pipe(sync_pipe[1]));
  int deny = load_t(PT_CGROUP_SKB, 0, skb_deny_all, NINSN(skb_deny_all));
  CHECK(deny >= 0, "deny program loads");
  if (deny < 0) PARITY_DONE();

  int r;
  r = scenario("i_udp", deny, AT_INGRESS, ingress_udp, 1);
  CHECK(r == 0, "ingress drop, udp: %d", r);
  r = scenario("i_syn", deny, AT_INGRESS, ingress_tcp_syn, 1);
  CHECK(r == 0, "ingress drop, tcp syn: %d", r);
  r = scenario("i_data", deny, AT_INGRESS, ingress_tcp_data, 0);
  CHECK(r == 0, "ingress drop, tcp data: %d", r);
  r = scenario("e_udp", deny, AT_EGRESS, egress_udp, 1);
  CHECK(r == 0, "egress drop, udp: %d", r);
  r = scenario("e_tcp", deny, AT_EGRESS, egress_tcp, 1);
  CHECK(r == 0, "egress drop, tcp syn: %d", r);

  // Outside the cgroup nothing is dropped: UDP loopback still works.
  int rx = udp_bound(), tx = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in to = lo_addr(rx);
  char b[8] = "ok";
  CHECK(sendto(tx, b, 2, 0, (struct sockaddr*)&to, sizeof(to)) == 2, "send outside the cgroup");
  CHECK(wait_fd(rx, POLLIN, 1000) && recv(rx, b, sizeof(b), 0) == 2, "delivery outside the cgroup");
  PARITY_DONE();
}
