#define _GNU_SOURCE
// /proc/sys/net belongs to the network namespace of the task that uses it
// (Linux: net sysctl tables are per netns, looked up in current's netns). A
// process that unshares its network namespace and writes ip_forward, IPv6
// forwarding, ip_local_port_range or tcp_sack through the same /proc mount
// changes its own namespace only: the first namespace keeps its values.
// (An Android container's netd writes ip_forward=0 at start; that must not
// turn off forwarding, and so published ports, in the engine's namespace.)
#include <fcntl.h>
#include <sched.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

struct knob {
  const char* path;
  const char* mine;    // value the first namespace sets
  const char* theirs;  // value the child writes in its own namespace
};

static const struct knob knobs[] = {
    {"/proc/sys/net/ipv4/ip_forward", "1", "0"},
    {"/proc/sys/net/ipv6/conf/all/forwarding", "1", "0"},
    {"/proc/sys/net/ipv4/ip_local_port_range", "32768\t60999", "40000\t50000"},
    {"/proc/sys/net/ipv4/tcp_sack", "1", "0"},
};
#define NKNOBS (int)(sizeof(knobs) / sizeof(knobs[0]))

static int put(const char* path, const char* v) {
  int fd = open(path, O_WRONLY);
  if (fd < 0) return -1;
  int n = strlen(v);
  int r = write(fd, v, n) == n ? 0 : -1;
  close(fd);
  return r;
}

// Reads path into b, without the trailing newline.
static int get(const char* path, char* b, int len) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return -1;
  int n = read(fd, b, len - 1);
  close(fd);
  if (n < 0) return -1;
  while (n > 0 && (b[n - 1] == '\n' || b[n - 1] == ' ')) n--;
  b[n] = 0;
  return 0;
}

// Compares ignoring the kind of whitespace between numbers.
static int same(const char* a, const char* b) {
  for (;;) {
    while (*a == ' ' || *a == '\t') a++;
    while (*b == ' ' || *b == '\t') b++;
    if (*a != *b) return 0;
    if (!*a) return 1;
    a++, b++;
  }
}

int main(void) {
  int present[NKNOBS];
  char b[64];
  for (int i = 0; i < NKNOBS; i++) {
    present[i] = access(knobs[i].path, F_OK) == 0;
    if (!present[i]) {
      printf("%s: absent here, not checked\n", knobs[i].path);
      continue;
    }
    CHECK_OK(put(knobs[i].path, knobs[i].mine));
  }
  pid_t pid = fork();
  if (pid == 0) {
    if (unshare(CLONE_NEWNET) < 0) _exit(77);
    int bad = 0;
    for (int i = 0; i < NKNOBS; i++) {
      if (!present[i]) continue;
      if (put(knobs[i].path, knobs[i].theirs) < 0 || get(knobs[i].path, b, sizeof(b)) < 0 || !same(b, knobs[i].theirs)) {
        printf("child: %s did not take %s\n", knobs[i].path, knobs[i].theirs);
        bad = 1;
      }
    }
    _exit(bad);
  }
  int st = 0;
  CHECK(waitpid(pid, &st, 0) == pid, "waitpid");
  if (WIFEXITED(st) && WEXITSTATUS(st) == 77) SKIP("unshare(CLONE_NEWNET) is not allowed here");
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child wrote its own namespace's values: status %d", st);
  for (int i = 0; i < NKNOBS; i++) {
    if (!present[i]) continue;
    CHECK(get(knobs[i].path, b, sizeof(b)) == 0 && same(b, knobs[i].mine), "%s in the first namespace: got '%s', want '%s'",
          knobs[i].path, b, knobs[i].mine);
  }
  PARITY_DONE();
}
