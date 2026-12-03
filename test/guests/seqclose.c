// conmon's attach-socket shutdown on a SOCK_SEQPACKET Unix socket, repeated: a forked server
// accepts non-blocking, reads the client's data to 0, shutdown(SHUT_RD), sends one message,
// close()s the connection and the listener and _exit()s. The client (the parent, as Go's
// netpoller reads) must see the message and then EOF. A missing EOF is the stdin hang of
// `podman run -i`. Usage: seqclose [N=2000] [exitonly|blocking]
// exitonly: no close(), the exit's fd table release closes the socket.
// blocking: the client reads with blocking read() in a thread, alarm() as the timeout.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int iter, got_msg, blocking;
static pid_t pid;

static void hang(void) {
  int st, done = waitpid(pid, &st, WNOHANG) == pid;
  char b[160];
  int n = snprintf(b, sizeof b, "seqclose: HANG at iteration %d (got message=%d, child exited=%d via waitpid WNOHANG)\n", iter, got_msg, done);
  write(1, b, n);
  _exit(1);
}

static void server(int l, int exitonly) {
  int c = accept(l, 0, 0);
  fcntl(c, F_SETFL, O_NONBLOCK);
  struct pollfd p = {c, POLLIN, 0};
  char buf[64];
  ssize_t r;
  do { poll(&p, 1, -1); r = read(c, buf, sizeof buf); } while (r > 0 || (r < 0 && errno == EAGAIN));
  shutdown(c, SHUT_RD);
  write(c, "\2hi\n", 4);
  if (!exitonly) { close(c); close(l); }
  _exit(0);
}

// Reads until EAGAIN (or EOF); returns 1 at EOF.
static int drain(int fd) {
  char buf[64];
  for (;;) {
    ssize_t r = read(fd, buf, sizeof buf);
    if (r == 0) return 1;
    if (r < 0) { if (errno == EINTR) continue; if (errno != EAGAIN) { perror("read"); exit(1); } return 0; }
    got_msg = 1;
  }
}

static void *blockread(void *a) {
  while (!drain((int)(long)a)) ;
  return 0;
}

int main(int argc, char **argv) {
  int n = argc > 1 ? atoi(argv[1]) : 2000;
  int exitonly = argc > 2 && !strcmp(argv[2], "exitonly");
  blocking = argc > 2 && !strcmp(argv[2], "blocking");
  if (blocking) signal(SIGALRM, (void (*)(int))hang);
  for (iter = 0; iter < n; iter++) {
    struct sockaddr_un u = {.sun_family = AF_UNIX};
    snprintf(u.sun_path, sizeof u.sun_path, "/tmp/seqclose.%d.%d", getpid(), iter);
    int l = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (bind(l, (struct sockaddr *)&u, sizeof u) || listen(l, 1)) { perror("listen"); return 1; }
    got_msg = 0;
    if (!(pid = fork())) server(l, exitonly);
    close(l); // the child's copy is the only listener, as in conmon
    int c = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (connect(c, (struct sockaddr *)&u, sizeof u)) { perror("connect"); return 1; }
    unlink(u.sun_path);
    if (blocking) {
      write(c, "x", 1); shutdown(c, SHUT_WR);
      pthread_t t;
      alarm(5);
      pthread_create(&t, 0, blockread, (void *)(long)c);
      pthread_join(t, 0);
      alarm(0);
    } else {
      fcntl(c, F_SETFL, O_NONBLOCK);
      int e = epoll_create1(0);
      struct epoll_event ev = {.events = EPOLLIN | EPOLLRDHUP | EPOLLET, .data.fd = c};
      epoll_ctl(e, EPOLL_CTL_ADD, c, &ev);
      write(c, "x", 1); shutdown(c, SHUT_WR);
      int eof = drain(c);
      while (!eof) {
        if (epoll_wait(e, &ev, 1, 5000) == 0) hang();
        eof = drain(c);
      }
      close(e);
    }
    close(c);
    waitpid(pid, 0, 0);
    if (!got_msg) { printf("seqclose: EOF without message at iteration %d\n", iter); return 1; }
  }
  printf("seqclose ok %d\n", n);
  return 0;
}
