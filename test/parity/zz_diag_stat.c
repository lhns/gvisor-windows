#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>
static void cat(const char *p) {
  char b[4096]; FILE *f = fopen(p, "r");
  printf("--- %s\n", p);
  if (!f) { perror("open"); return; }
  size_t n = fread(b, 1, sizeof b - 1, f); b[n] = 0; fputs(b, stdout); fclose(f);
}
int main(void) {
  struct utsname u; uname(&u); printf("%s %s\n", u.release, u.version);
  cat("/proc/self/stat"); cat("/proc/self/attr/current");
  cat("/proc/sys/kernel/yama/ptrace_scope"); cat("/proc/self/status");
  cat("/proc/sys/kernel/randomize_va_space");
  return 0;
}
