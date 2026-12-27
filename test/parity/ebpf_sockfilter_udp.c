#define _GNU_SOURCE
// SO_ATTACH_BPF of a SOCKET_FILTER program on a UDP socket (sk_attach_bpf,
// sk_filter_trim_cap): the program sees the packet from the UDP header on, so
// the first payload byte is at offset 8; result 0 drops, a smaller length
// trims but never below the UDP header; SO_DETACH_BPF restores delivery;
// the wrong program type is EINVAL; getsockopt(SO_GET_FILTER) on an eBPF
// filter is EACCES.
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
#ifndef SO_GET_FILTER
#define SO_GET_FILTER SO_ATTACH_FILTER
#endif

// Returns ret if the byte at off is c, else 0 (LD_ABS needs ctx in r6).
static int load_byte_filter(int off, int c, int ret) {
  struct insn p[] = {
      INSN(I_MOV_REG, 6, 1, 0, 0),
      INSN(0x30, 0, 0, 0, off),  // r0 = *(u8 *)skb[off]
      INSN(0x55, 0, 0, 2, c),    // if r0 != c goto +2
      INSN(I_MOV_IMM, 0, 0, 0, ret),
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

static struct sockaddr_in dst;

static void put(int s, const char* msg) {
  CHECK(sendto(s, msg, strlen(msg), 0, (struct sockaddr*)&dst, sizeof(dst)) == (ssize_t)strlen(msg), "sendto %s", msg);
}

// Receives one datagram (waiting up to 2 s); returns its length or -1.
static int get(int s, char* buf, int cap) {
  if (!readable(s, 2000)) return -1;
  ssize_t n = recv(s, buf, cap, 0);
  return (int)n;
}

int main(void) {
  int rx = socket(AF_INET, SOCK_DGRAM, 0);
  int tx = socket(AF_INET, SOCK_DGRAM, 0);
  CHECK(rx >= 0 && tx >= 0, "sockets");
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  CHECK_OK(bind(rx, (struct sockaddr*)&a, sizeof(a)));
  socklen_t al = sizeof(a);
  CHECK_OK(getsockname(rx, (struct sockaddr*)&a, &al));
  dst = a;
  char buf[64];

  // Accept only payloads starting with 'k'.
  int keep = load_byte_filter(8, 'k', 0xffff);
  CHECK(keep >= 0, "load keep filter");
  CHECK_OK(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &keep, sizeof(keep)));
  put(tx, "drop1");
  put(tx, "kept1");
  put(tx, "drop2");
  put(tx, "kept2");
  put(tx, "kend");
  CHECK(get(rx, buf, sizeof(buf)) == 5 && !memcmp(buf, "kept1", 5), "first delivered is kept1");
  CHECK(get(rx, buf, sizeof(buf)) == 5 && !memcmp(buf, "kept2", 5), "second delivered is kept2");
  CHECK(get(rx, buf, sizeof(buf)) == 4 && !memcmp(buf, "kend", 4), "third delivered is kend");
  CHECK(!readable(rx, 200), "nothing else was delivered");

  // The filter is an eBPF program: it cannot be read back.
  socklen_t gl = 0;
  CHECK_ERRNO(getsockopt(rx, SOL_SOCKET, SO_GET_FILTER, NULL, &gl), EACCES);

  // Detach restores delivery; a second detach is ENOENT.
  CHECK_OK(setsockopt(rx, SOL_SOCKET, SO_DETACH_BPF, &keep, sizeof(keep)));
  put(tx, "dropped?");
  CHECK(get(rx, buf, sizeof(buf)) == 8 && !memcmp(buf, "dropped?", 8), "delivered after detach");
  CHECK_ERRNO(setsockopt(rx, SOL_SOCKET, SO_DETACH_BPF, &keep, sizeof(keep)), ENOENT);
  gl = 0;
  CHECK(getsockopt(rx, SOL_SOCKET, SO_GET_FILTER, NULL, &gl) == 0, "get filter with none attached");

  // A result below the packet length trims the payload.
  int trim = load_byte_filter(8, 'a', 12);  // 8 header bytes + 4
  CHECK(trim >= 0, "load trim filter");
  CHECK_OK(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &trim, sizeof(trim)));
  put(tx, "abcdefgh");
  put(tx, "zzzz");
  put(tx, "aend");
  CHECK(get(rx, buf, sizeof(buf)) == 4 && !memcmp(buf, "abcd", 4), "trimmed to abcd");
  CHECK(get(rx, buf, sizeof(buf)) == 4 && !memcmp(buf, "aend", 4), "zzzz dropped, aend kept whole");
  CHECK(!readable(rx, 200), "nothing else was delivered after the trim");

  // The result never trims below the UDP header (cap = sizeof(udphdr)).
  int tiny = load_byte_filter(8, 'x', 1);
  CHECK(tiny >= 0, "load tiny filter");
  CHECK_OK(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &tiny, sizeof(tiny)));  // replaces trim
  put(tx, "xyz");
  CHECK(get(rx, buf, sizeof(buf)) == 0, "trimmed to the header: empty datagram");
  put(tx, "abcdefgh");  // no longer filtered by the trim program
  CHECK(!readable(rx, 300), "tiny filter drops what it does not match");

  // Wrong type and bad fd.
  int dev = prog_load_dev("dev");
  CHECK(dev >= 0, "load device program");
  CHECK_ERRNO(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &dev, sizeof(dev)), EINVAL);
  int bad = 9999;
  CHECK_ERRNO(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &bad, sizeof(bad)), EBADF);
  int nul = open("/dev/null", O_RDONLY);
  CHECK_ERRNO(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &nul, sizeof(nul)), EINVAL);

  // Closing the socket releases its reference; the program fd stays usable.
  close(rx);
  CHECK(prog_id(tiny) != 0, "program survives the socket");
  PARITY_DONE();
}
