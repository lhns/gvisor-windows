// temporary probe: prints what the native kernel does; always passes.
#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <unistd.h>
#include "parity.h"
int main(void) {
  struct utsname u; uname(&u); printf("release %s\n", u.release);
  const char* tests[] = {"some 150000 1000000", "full 150000 1000000", "some 100000 500000",
    "full 100000 500000", "some 150000 400000", "some 150000 10000000", "some 150000 10000001",
    "some 150000 11000000", "some 150000 100000000", "some 1000001 1000000", "some 0 1000000",
    "some 1000000 1000000", "some 150000 2000000", "some 150000 1500000", "some 150000 499999",
    "some 1 500000", "some 150000", "bogus 1 1", "some 150000 1000000 extra", "some  150000   1000000\n"};
  const char* res[] = {"cpu", "memory", "io"};
  for (int r = 0; r < 3; r++) for (unsigned i = 0; i < sizeof(tests)/sizeof(*tests); i++) {
    char p[64]; snprintf(p, sizeof p, "/proc/pressure/%s", res[r]);
    int fd = open(p, O_RDWR);
    if (fd < 0) { printf("%s open errno %d\n", p, errno); continue; }
    errno = 0; ssize_t n = write(fd, tests[i], strlen(tests[i]));
    printf("%s '%s' -> %zd errno %d\n", res[r], tests[i], n, n < 0 ? errno : 0);
    if (r == 1 && i == 0) {
      int ep = epoll_create1(0); struct epoll_event ev = {.events = EPOLLPRI}, out[2];
      printf("epoll_ctl %d\n", epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
      int m = epoll_wait(ep, out, 2, 200); printf("trigger epoll n=%d ev=%x\n", m, m>0?out[0].events:0);
    }
    close(fd);
  }
  struct stat st; stat("/proc/pressure/memory", &st); printf("mode %o\n", st.st_mode & 07777);
  { int fd = open("/proc/pressure/memory", O_RDWR); int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLPRI}, out[2];
    printf("epoll_ctl %d\n", epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
    int m = epoll_wait(ep, out, 2, 200); printf("notrigger epoll n=%d ev=%x\n", m, m>0?out[0].events:0);
    char b[256]; ssize_t n = read(fd, b, 255); b[n>0?n:0]=0; printf("%s", b);
    struct pollfd pf = {fd, POLLIN|POLLPRI|POLLOUT, 0}; poll(&pf, 1, 0); printf("poll revents %x\n", pf.revents); }
  mkdir("/m", 0755); mount("tmpfs", "/m", "tmpfs", 0, "");
  mknod("/m/hw", S_IFCHR | 0666, makedev(10, 183));
  int fd = open("/m/hw", O_RDONLY); printf("hw open %d errno %d\n", fd, fd<0?errno:0);
  if (fd >= 0) { char b[8]; errno = 0; ssize_t n = read(fd, b, 8); printf("hw read %zd errno %d\n", n, n<0?errno:0);
    close(fd); }
  fd = open("/m/hw", O_WRONLY); if (fd >= 0) { errno=0; ssize_t n = write(fd, "x", 1); printf("hw write %zd errno %d\n", n, n<0?errno:0); }
  char b[64]={0}; int f = open("/sys/class/misc/hw_random/rng_current", O_RDONLY); if (f>=0) { read(f,b,63); printf("rng_current %s", b);} else printf("no rng_current\n");
  return 0;
}
