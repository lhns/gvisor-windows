// /proc/pressure/{cpu,memory,io} (PSI): lmkd exits when memory pressure
// events are unsupported. Format, trigger writes, EBUSY/EINVAL, and poll.
// Real pressure is not produced here: the fd must stay quiet when idle.
#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "parity.h"

static int is_gvisor(void) {
  struct utsname u;
  uname(&u);
  return strstr(u.release, "gvisor") != NULL;
}

// wr writes s with its NUL, as lmkd does: psi_write replaces the last byte of
// the buffer by NUL, so a write without one loses its last character.
static int wr(int fd, const char* s) {
  ssize_t n = write(fd, s, strlen(s) + 1);
  return n == (ssize_t)strlen(s) + 1 ? 0 : -errno;
}

static void check_format(const char* path, int want_full) {
  char b[512];
  int fd = open(path, O_RDONLY);
  CHECK(fd >= 0, "open %s", path);
  if (fd < 0) return;
  ssize_t n = read(fd, b, sizeof(b) - 1);
  CHECK(n > 0, "read %s", path);
  b[n > 0 ? n : 0] = 0;
  float a1, a2, a3;
  unsigned long long total;
  int off = 0, c = 0;
  CHECK(sscanf(b, "some avg10=%f avg60=%f avg300=%f total=%llu\n%n", &a1, &a2,
               &a3, &total, &c) == 4 && c > 0, "%s some line: %s", path, b);
  off = c;
  int has_full = sscanf(b + off, "full avg10=%f avg60=%f avg300=%f total=%llu\n%n",
                        &a1, &a2, &a3, &total, &c) == 4;
  if (want_full) CHECK(has_full, "%s full line missing: %s", path, b);
  if (has_full) CHECK(b[off + c] == 0, "%s trailing data: %s", path, b);
  // A second read after seeking back sees the file again.
  CHECK(lseek(fd, 0, SEEK_SET) == 0, "seek");
  CHECK(read(fd, b, sizeof(b)) > 0, "re-read %s", path);
  struct stat st;
  CHECK_OK(fstat(fd, &st));
  CHECK((st.st_mode & 0444) == 0444, "%s mode %o", path, st.st_mode);
  close(fd);
}

int main(void) {
  const char* files[] = {"/proc/pressure/cpu", "/proc/pressure/memory",
                         "/proc/pressure/io"};
  if (access(files[1], F_OK) != 0) {
    if (!is_gvisor()) SKIP("native kernel has no PSI");
    CHECK(0, "%s missing", files[1]);
    PARITY_DONE();
  }
  check_format(files[0], 0);  // cpu has a full line only on newer kernels
  check_format(files[1], 1);
  check_format(files[2], 1);

  for (int i = 0; i < 3; i++) {
    const char* path = files[i];
    int fd = open(path, O_RDWR);
    CHECK(fd >= 0, "open %s rw", path);
    if (fd < 0) continue;
    CHECK(wr(fd, "bogus 150000 1000000") == -EINVAL, "%s bogus kind", path);
    CHECK(wr(fd, "some 150000") == -EINVAL, "%s missing window", path);
    CHECK(wr(fd, "some 150000 10000001") == -EINVAL, "%s window > 10s", path);
    CHECK(wr(fd, "some 1000001 1000000") == -EINVAL, "%s threshold > window", path);
    CHECK(wr(fd, "some 0 1000000") == -EINVAL, "%s zero threshold", path);

    // Without a trigger poll reports an error and PRI at once.
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLPRI, .data.fd = fd}, out[2];
    CHECK_OK(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
    int n = epoll_wait(ep, out, 2, 100);
    CHECK(n == 1 && (out[0].events & (EPOLLPRI | EPOLLERR)) ==
                        (EPOLLPRI | EPOLLERR),
          "%s no trigger: epoll n=%d events %x", path, n,
          n > 0 ? out[0].events : 0);

    // Without the NUL the window is 100000 us: too small.
    CHECK(write(fd, "some 150000 1000000", 19) == -1 && errno == EINVAL,
          "%s last byte not dropped", path);
    CHECK(wr(fd, "some 150000 1000000") == 0, "%s create trigger", path);
    CHECK(wr(fd, "some 150000 1000000") == -EBUSY, "%s second trigger", path);
    CHECK(wr(fd, "full 150000 1000000") == -EBUSY, "%s second (full) trigger", path);
    // With a trigger present EBUSY comes before the argument checks.
    CHECK(wr(fd, "some 150000 10000001") == -EBUSY, "%s EBUSY beats EINVAL", path);

    // A busy runner may have real pressure natively, so the trigger may fire;
    // it must never report an error, and an event may only be POLLPRI.
    n = epoll_wait(ep, out, 2, 200);
    CHECK(n == 0 || (n == 1 && out[0].events == EPOLLPRI),
          "%s idle trigger: epoll n=%d events %x", path, n,
          n > 0 ? out[0].events : 0);
    struct pollfd pfd = {fd, POLLPRI, 0};
    int pn = poll(&pfd, 1, 50);
    CHECK(pn == 0 || (pn == 1 && pfd.revents == POLLPRI),
          "%s idle trigger: poll revents %x", path, pfd.revents);
    close(ep);
    close(fd);

    // Closing the fd destroys the trigger: a new fd can create one.
    fd = open(path, O_RDWR);
    CHECK(fd >= 0 && wr(fd, "full 100000 500000") == 0, "%s full trigger", path);
    close(fd);
  }

  // Without CAP_SYS_RESOURCE (the files are 0666) the window must be a
  // multiple of 2 s.
  pid_t p = fork();
  if (p == 0) {
    if (setgid(1000) || setuid(1000)) _exit(2);
    int fd = open(files[1], O_RDWR);
    if (fd < 0) _exit(3);
    if (wr(fd, "some 150000 1000000") != -EINVAL) _exit(4);
    if (wr(fd, "some 150000 3000000") != -EINVAL) _exit(5);
    if (wr(fd, "some 150000 2000000") != 0) _exit(6);
    _exit(0);
  }
  int status = 0;
  waitpid(p, &status, 0);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
        "unprivileged trigger: status %d", status);
  PARITY_DONE();
}
