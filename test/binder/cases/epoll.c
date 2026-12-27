// epoll on a binder fd, as servicemanager's Looper uses it: the context manager
// enters the looper, adds its fd to an epoll set (EPOLLIN), sees nothing while
// idle and is woken when a transaction arrives. Rules are those of the native
// driver (binder_poll).
#include "bhelp.h"

#include <sys/epoll.h>

int main(void) {
  bsetup();
  int fd = become_cm(NULL);
  int ep = epoll_create1(EPOLL_CLOEXEC);
  CHECK_OK(ep);
  struct epoll_event ev = {.events = EPOLLIN, .data.u64 = 0xb1d};
  CHECK_OK(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
  struct epoll_event got[2];
  CHECK(epoll_wait(ep, got, 2, 0) == 0, "idle context manager is not readable");
  struct pollfd pf = {.fd = fd, .events = POLLIN};
  CHECK(poll(&pf, 1, 0) == 0, "poll: idle context manager is not readable");

  int p[2];
  CHECK_OK(pipe(p));
  pid_t c = fork();
  if (c == 0) {
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    char x;
    if (read(p[0], &x, 1) != 1) _exit(2);
    npend = pidx = 0;
    int cfd = bopen(NULL);
    struct wb w = {.n = 0};
    wb_txn(&w, 0, 0, SRV_EMPTY, TF_ONE_WAY, NULL, 0, NULL, 0, -1);
    if (wb_send(cfd, &w) < 0) _exit(3);
    struct br b;
    for (;;) {
      if (br_next(cfd, &b) < 0) _exit(4);
      if (b.cmd == BR_TRANSACTION_COMPLETE) break;
    }
    pause();
    _exit(0);
  }
  // The sender starts only once this thread sleeps in epoll_wait.
  if (write(p[1], "g", 1) != 1) exit(1);
  int n = epoll_wait(ep, got, 2, 5000);
  CHECK(n == 1, "woken by an incoming transaction (n=%d errno=%d)", n, n < 0 ? errno : 0);
  if (n == 1) {
    CHECK(got[0].events == EPOLLIN, "events %#x", got[0].events);
    CHECK(got[0].data.u64 == 0xb1d, "data %llx", (unsigned long long)got[0].data.u64);
  }
  CHECK(poll(&pf, 1, 0) == 1 && pf.revents == POLLIN, "poll readable (revents %#x)", pf.revents);
  struct br b;
  CHECK(br_wait(fd, BR_TRANSACTION, &b) == 0, "the transaction is there");
  CHECK(b.tr.code == SRV_EMPTY && (b.tr.flags & TF_ONE_WAY), "code %#x flags %#x", b.tr.code, b.tr.flags);
  struct wb w = {.n = 0};
  wb_free(&w, b.tr.data.ptr.buffer);
  CHECK_OK(wb_send(fd, &w));
  CHECK(epoll_wait(ep, got, 2, 0) == 0, "not readable once drained");
  CHECK_OK(epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev));
  CHECK_OK(epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL));
  kill(c, SIGKILL);
  waitpid(c, NULL, 0);
  PARITY_DONE();
}
