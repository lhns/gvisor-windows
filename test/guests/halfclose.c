// A TCP server that reads one connection to EOF, then answers on the same
// connection, as a container's stdin over an attach does (results 3j). It needs
// the client's half-close to get there. Usage: halfclose PORT|/unix/path [DELAY_SECONDS]
// (a path serves on a Unix stream socket; the delay is slept before binding, so a test
// can connect to a forwarder before anything listens).
#include <netinet/in.h>
#include <sys/un.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
  int one = 1, l;
  if (argc > 2) sleep(atoi(argv[2]));
  if (argc > 1 && argv[1][0] == '/') {
    l = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un u = {.sun_family = AF_UNIX};
    strncpy(u.sun_path, argv[1], sizeof u.sun_path - 1);
    unlink(argv[1]);
    if (bind(l, (struct sockaddr *)&u, sizeof u) || listen(l, 1)) { perror("listen"); return 1; }
  } else {
    l = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(argc > 1 ? atoi(argv[1]) : 8888)};
    if (bind(l, (struct sockaddr *)&a, sizeof a) || listen(l, 1)) { perror("listen"); return 1; }
  }
  printf("listening\n"); fflush(stdout);
  int c = accept(l, 0, 0);
  if (c < 0) { perror("accept"); return 1; }
  char buf[4096], got[4096]; size_t n = 0; ssize_t r;
  while ((r = read(c, buf, sizeof buf)) > 0) {
    if (n + r < sizeof got) { memcpy(got + n, buf, r); n += r; }
  }
  if (r < 0) { perror("read"); return 1; }
  char msg[4200];
  int m = snprintf(msg, sizeof msg, "eof after %zu bytes: %.*s", n, (int)n, got);
  write(c, msg, m);
  close(c);
  printf("answered\n"); fflush(stdout);
  return 0;
}
