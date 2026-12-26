// temporary probe: prints what the native kernel does; always passes.
#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/wait.h>
#include <unistd.h>
#include "parity.h"
static void probe(const char* who) {
  const char* win[] = {"1", "1000", "10000", "49999", "50000", "50001", "100000", "499999", "500000", "999999",
    "1000000", "1500000", "2000000", "4000000", "9999999", "10000000", "10000001", "20000000", "4294967295"};
  for (unsigned i = 0; i < sizeof(win)/sizeof(*win); i++) {
    char b[64]; snprintf(b, sizeof b, "some 1 %s", win[i]);
    int fd = open("/proc/pressure/memory", O_RDWR);
    if (fd < 0) { printf("%s open errno %d\n", who, errno); return; }
    errno = 0; ssize_t n = write(fd, b, strlen(b) + 1);
    printf("%s '%s' -> %zd errno %d\n", who, b, n, n < 0 ? errno : 0);
    close(fd);
  }
  int fd = open("/proc/pressure/memory", O_RDWR);
  const char* t[] = {"some 1000000 1000000", "full 1 1000000", "some 0 1000000", "some 1000001 1000000"};
  for (unsigned i = 0; i < 4; i++) {
    int f = open("/proc/pressure/memory", O_RDWR);
    errno = 0; ssize_t n = write(f, t[i], strlen(t[i]) + 1);
    printf("%s '%s' -> %zd errno %d\n", who, t[i], n, n < 0 ? errno : 0); close(f);
  }
  close(fd);
}
int main(void) {
  probe("root");
  pid_t p = fork();
  if (p == 0) { if (setgid(1000) || setuid(1000)) _exit(2); probe("uid1000"); _exit(0); }
  int st; waitpid(p, &st, 0);
  return 0;
}
