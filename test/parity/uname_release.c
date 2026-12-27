// The kernel release/version reported by uname(2), /proc/sys/kernel/* and /proc/version must agree; with --kernel-release=6.6.0 the Sentry reports 6.6.0-gvisor.
// parity-runsc-flags: --kernel-release=6.6.0
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "parity.h"

// slurp reads path into b, strips one trailing newline.
static void slurp(const char* path, char* b, size_t sz) {
  b[0] = 0;
  int fd = open(path, O_RDONLY);
  CHECK(fd >= 0, "open %s", path);
  if (fd < 0) return;
  ssize_t n = read(fd, b, sz - 1);
  CHECK(n > 0, "read %s", path);
  b[n > 0 ? n : 0] = 0;
  close(fd);
  size_t l = strlen(b);
  if (l > 0 && b[l - 1] == '\n') b[l - 1] = 0;
}

int main(void) {
  struct utsname u;
  CHECK_OK(uname(&u));
  const char* r = u.release;
  const char* v = u.version;

  char b[4096];
  slurp("/proc/sys/kernel/osrelease", b, sizeof(b));
  CHECK(strcmp(b, r) == 0, "osrelease '%s' != uname release '%s'", b, r);
  slurp("/proc/sys/kernel/version", b, sizeof(b));
  CHECK(strcmp(b, v) == 0, "kernel/version '%s' != uname version '%s'", b, v);

  slurp("/proc/version", b, sizeof(b));
  char want[256];
  snprintf(want, sizeof(want), "Linux version %s ", r);
  CHECK(strncmp(b, want, strlen(want)) == 0, "/proc/version '%s' lacks prefix '%s'", b, want);
  CHECK(strstr(b, v) != NULL, "/proc/version '%s' lacks version '%s'", b, v);

  if (strstr(r, "gvisor") != NULL)
    CHECK(strcmp(r, "6.6.0-gvisor") == 0, "release '%s', want 6.6.0-gvisor", r);
  PARITY_DONE();
}
