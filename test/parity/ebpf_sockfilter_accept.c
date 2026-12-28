#define _GNU_SOURCE
// A TCP connection accepted from a listener inherits the listener's
// SO_ATTACH_BPF filter (sk_clone_lock copies sk_filter with a reference): the
// filter drops the client's data segments (PSH set; the handshake segments
// pass) before the accepted socket sees them, SO_DETACH_BPF on the accepted
// socket succeeds (it holds a filter of its own) and the retransmitted data
// then arrives. A connection that is never accepted does not matter to the
// filter's lifetime: the listener closes with it pending, and the program fd
// stays usable.
// parity-runsc-flags: --ebpf
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include "ebpf.h"

#ifndef SO_ATTACH_BPF
#define SO_ATTACH_BPF 50
#endif
#ifndef SO_DETACH_BPF
#define SO_DETACH_BPF SO_DETACH_FILTER
#endif

// Seen from the TCP header: returns 0 (drop) for a segment with PSH set
// (byte 13, flag 0x08), else 0xffff (keep).
static int drop_psh_filter(void) {
  struct insn p[] = {
      INSN(I_MOV_REG, 6, 1, 0, 0),
      INSN(0x30, 0, 0, 0, 13),    // r0 = *(u8 *)skb[13]: the TCP flags
      INSN(0x45, 0, 0, 2, 0x08),  // if r0 & PSH goto +2
      INSN(I_MOV_IMM, 0, 0, 0, 0xffff),
      INSN(I_EXIT, 0, 0, 0, 0),
      INSN(I_MOV_IMM, 0, 0, 0, 0),
      INSN(I_EXIT, 0, 0, 0, 0),
  };
  return load_t(PT_SOCKET_FILTER, 0, p, NINSN(p));
}

static int readable(int fd, int ms) {
  struct pollfd p = {.fd = fd, .events = POLLIN};
  return poll(&p, 1, ms) > 0;
}

int main(void) {
  int lis = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(lis >= 0, "listener socket");
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  CHECK_OK(bind(lis, (struct sockaddr*)&a, sizeof(a)));
  CHECK_OK(listen(lis, 8));
  socklen_t al = sizeof(a);
  CHECK_OK(getsockname(lis, (struct sockaddr*)&a, &al));

  int flt = drop_psh_filter();
  CHECK(flt >= 0, "load filter");
  CHECK_OK(setsockopt(lis, SOL_SOCKET, SO_ATTACH_BPF, &flt, sizeof(flt)));

  int cli = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(cli >= 0, "client socket");
  CHECK_OK(connect(cli, (struct sockaddr*)&a, sizeof(a)));
  // A second connection stays in the accept queue until the listener closes.
  int pending = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(pending >= 0, "pending client socket");
  CHECK_OK(connect(pending, (struct sockaddr*)&a, sizeof(a)));
  int acc = accept(lis, NULL, NULL);
  CHECK(acc >= 0, "accept");

  // The data segment is dropped by the filter the accepted socket inherited.
  CHECK(write(cli, "ping", 4) == 4, "client write");
  CHECK(!readable(acc, 500), "data reached the accepted socket through its inherited filter");

  // The accepted socket has a filter of its own: detach succeeds once.
  CHECK_OK(setsockopt(acc, SOL_SOCKET, SO_DETACH_BPF, &flt, sizeof(flt)));
  CHECK_ERRNO(setsockopt(acc, SOL_SOCKET, SO_DETACH_BPF, &flt, sizeof(flt)), ENOENT);

  // The retransmission is delivered now.
  char buf[16];
  CHECK(readable(acc, 5000), "retransmitted data arrives after the detach");
  CHECK(read(acc, buf, sizeof(buf)) == 4 && !memcmp(buf, "ping", 4), "payload");

  // The listener's own filter is unaffected by the child's detach.
  CHECK_OK(setsockopt(lis, SOL_SOCKET, SO_DETACH_BPF, &flt, sizeof(flt)));

  // Close the listener with a connection pending: the unaccepted child must
  // not keep the program (nothing observable, but it must not crash or hang).
  CHECK_OK(setsockopt(lis, SOL_SOCKET, SO_ATTACH_BPF, &flt, sizeof(flt)));
  close(lis);
  close(pending);
  close(acc);
  close(cli);
  CHECK(prog_id(flt) != 0, "program survives the sockets");
  PARITY_DONE();
}
