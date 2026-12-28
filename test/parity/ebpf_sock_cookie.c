#define _GNU_SOURCE
// Per-socket BPF state (ADR 0079 "Hooks"): SO_COOKIE is a lazily assigned,
// non-zero, stable, unique 64-bit id (sock_gen_cookie); fchown(2) on the
// socket changes the owner uid (sockfs_setattr) and not the cookie; an
// accepted socket has its own cookie.
// parity-runsc-flags: --ebpf
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <sys/socket.h>
#include <unistd.h>

#include "parity.h"

#ifndef SO_COOKIE
#define SO_COOKIE 57
#endif

static uint64_t cookie_of(int fd) {
  uint64_t c = 0;
  socklen_t len = sizeof(c);
  if (getsockopt(fd, SOL_SOCKET, SO_COOKIE, &c, &len) < 0) return 0;
  if (len != sizeof(c)) return 0;
  return c;
}

int main(void) {
  int a = socket(AF_INET, SOCK_DGRAM, 0);
  int b = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(a >= 0 && b >= 0, "socket");
  uint64_t ca = cookie_of(a), cb = cookie_of(b);
  CHECK(ca != 0 && cb != 0, "cookies are non-zero: %llu %llu", (unsigned long long)ca, (unsigned long long)cb);
  CHECK(ca != cb, "cookies are unique");
  CHECK(cookie_of(a) == ca, "cookie is stable");

  // A short buffer is EINVAL (sock_getsockopt: len < sizeof(u64)).
  uint32_t small = 0;
  socklen_t sl = sizeof(small);
  CHECK_ERRNO(getsockopt(a, SOL_SOCKET, SO_COOKIE, &small, &sl), EINVAL);

  // fchown changes the owner, not the cookie.
  CHECK_OK(fchown(a, 1234, -1));
  CHECK(cookie_of(a) == ca, "cookie survives fchown");
  CHECK_OK(fchown(a, 0, -1));
  CHECK(cookie_of(a) == ca, "cookie survives a second fchown");

  // An accepted socket has its own cookie.
  struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  CHECK_OK(bind(b, (struct sockaddr *)&sa, sizeof(sa)));
  CHECK_OK(listen(b, 1));
  socklen_t sal = sizeof(sa);
  CHECK_OK(getsockname(b, (struct sockaddr *)&sa, &sal));
  int c = socket(AF_INET, SOCK_STREAM, 0);
  CHECK_OK(connect(c, (struct sockaddr *)&sa, sizeof(sa)));
  int d = accept(b, NULL, NULL);
  CHECK(d >= 0, "accept");
  uint64_t cc = cookie_of(c), cd = cookie_of(d);
  CHECK(cc != 0 && cd != 0 && cc != cd && cd != cb && cc != cb,
        "connected, accepted and listening sockets have distinct cookies %llu %llu %llu",
        (unsigned long long)cc, (unsigned long long)cd, (unsigned long long)cb);

  // Closing and recreating never reuses a cookie.
  close(a);
  int a2 = socket(AF_INET, SOCK_DGRAM, 0);
  uint64_t ca2 = cookie_of(a2);
  CHECK(ca2 != 0 && ca2 != ca && ca2 != cb && ca2 != cc && ca2 != cd, "new socket, new cookie");
  PARITY_DONE();
}
