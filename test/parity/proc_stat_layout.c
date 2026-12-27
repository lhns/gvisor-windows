// /proc/[pid]/stat memory-layout fields (fs/proc/array.c do_task_stat): bionic's
// pthread_getattr_np reads startstack (28) and looks for the /proc/self/maps
// line containing it. Checked in the process itself, in a forked child, in an
// exec'd image, and from an unprivileged reader (startcode/endcode 1,
// startstack and fields 45-51 zero).
#define _GNU_SOURCE
#include <fcntl.h>
#include <grp.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

extern char **environ;
static int data_var = 42;  // lives in the initialized data segment

typedef unsigned long long u64;

// Reads /proc/<pid>/stat; f[n] is field n (1-based, as proc(5)). Fields are
// parsed after the last ')' because comm may contain anything.
static int read_stat(const char *pid, u64 *f) {
  char path[64], buf[2048];
  snprintf(path, sizeof path, "/proc/%s/stat", pid);
  int fd = open(path, O_RDONLY);
  if (fd < 0) return -1;
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n <= 0) return -1;
  buf[n] = 0;
  char *p = strrchr(buf, ')');
  if (!p) return -1;
  p++;
  memset(f, 0, 53 * sizeof *f);
  while (*p == ' ') p++;
  p++;  // field 3, the state letter
  for (int i = 4; i <= 52; i++) {
    while (*p == ' ') p++;
    if (!*p || *p == '\n') return -1;
    f[i] = strtoull(p, &p, 10);
  }
  return 0;
}

static int find_stack(u64 *lo, u64 *hi) {
  FILE *m = fopen("/proc/self/maps", "r");
  if (!m) return -1;
  char line[512];
  int found = -1;
  while (fgets(line, sizeof line, m)) {
    if (strstr(line, "[stack]") && sscanf(line, "%llx-%llx", lo, hi) == 2) {
      found = 0;
      break;
    }
  }
  fclose(m);
  return found;
}

static void check_layout(int argc, char **argv, const char *what) {
  u64 f[53];
  printf("== %s\n", what);
  CHECK(read_stat("self", f) == 0, "%s: read stat", what);

  CHECK(f[29] == 0 && f[30] == 0, "%s: kstkesp/kstkeip %llu %llu", what, f[29], f[30]);

  // start_stack points at argc: argv - sizeof(long).
  CHECK(f[28] == (u64)(uintptr_t)argv - sizeof(long),
        "%s: startstack %#llx want %#llx", what, f[28],
        (u64)(uintptr_t)argv - sizeof(long));
  u64 lo = 0, hi = 0;
  CHECK(find_stack(&lo, &hi) == 0, "%s: no [stack] in maps", what);
  CHECK(f[28] >= lo && f[28] < hi, "%s: startstack %#llx not in [stack] %#llx-%#llx",
        what, f[28], lo, hi);

  u64 fn = (u64)(uintptr_t)&check_layout;
  CHECK(f[26] != 0 && f[26] != 1 && f[26] <= fn && fn < f[27],
        "%s: code %#llx-%#llx does not hold %#llx", what, f[26], f[27], fn);

  u64 dv = (u64)(uintptr_t)&data_var;
  CHECK(f[45] != 0 && f[45] <= dv && dv < f[46],
        "%s: data %#llx-%#llx does not hold %#llx", what, f[45], f[46], dv);
  CHECK(f[26] < f[27] && f[27] <= f[46], "%s: bounds order", what);
  u64 brk = (u64)(uintptr_t)sbrk(0);
  CHECK(f[47] != 0 && f[47] >= f[46] && f[47] <= brk,
        "%s: start_brk %#llx (end_data %#llx, sbrk(0) %#llx)", what, f[47], f[46], brk);

  // arg/env bounds match cmdline and environ.
  CHECK(argc >= 1 && f[48] == (u64)(uintptr_t)argv[0], "%s: arg_start %#llx want %p",
        what, f[48], (void *)argv[0]);
  CHECK(f[49] == (u64)(uintptr_t)(argv[argc - 1] + strlen(argv[argc - 1]) + 1),
        "%s: arg_end %#llx", what, f[49]);
  int ne = 0;
  while (environ[ne]) ne++;
  if (ne > 0) {
    CHECK(f[50] == (u64)(uintptr_t)environ[0], "%s: env_start %#llx want %p", what,
          f[50], (void *)environ[0]);
    CHECK(f[51] == (u64)(uintptr_t)(environ[ne - 1] + strlen(environ[ne - 1]) + 1),
          "%s: env_end %#llx", what, f[51]);
  }
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "child")) {
    check_layout(argc, argv, "exec'd image");
    PARITY_DONE();
  }

  check_layout(argc, argv, "self");

  // fork copies the layout.
  pid_t p = fork();
  CHECK(p >= 0, "fork");
  if (p == 0) {
    check_layout(argc, argv, "forked child");
    _exit(parity_failed);
  }
  int st = 0;
  CHECK(waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0,
        "forked child status %#x", st);

  // exec of a new image sets new values.
  p = fork();
  CHECK(p >= 0, "fork");
  if (p == 0) {
    char *av[] = {"layout-child-with-a-longer-name", "child", "x", NULL};
    char *ev[] = {"A=1", "BB=22", NULL};
    execve("/proc/self/exe", av, ev);
    _exit(120);
  }
  CHECK(waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0,
        "exec'd child status %#x", st);

  // An unprivileged reader is not permitted: startcode/endcode 1, the rest 0.
  char target[32];
  snprintf(target, sizeof target, "%d", (int)getpid());
  p = fork();
  CHECK(p >= 0, "fork");
  if (p == 0) {
    CHECK_OK(setgroups(0, NULL));
    CHECK_OK(setresgid(65534, 65534, 65534));
    CHECK_OK(setresuid(65534, 65534, 65534));
    u64 f[53];
    CHECK(read_stat(target, f) == 0, "unpriv: read stat");
    CHECK(f[26] == 1 && f[27] == 1, "unpriv: startcode %llu endcode %llu", f[26], f[27]);
    CHECK(f[28] == 0, "unpriv: startstack %#llx", f[28]);
    for (int i = 45; i <= 51; i++) CHECK(f[i] == 0, "unpriv: field %d = %#llx", i, f[i]);
    _exit(parity_failed);
  }
  CHECK(waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0,
        "unpriv child status %#x", st);

  PARITY_DONE();
}
