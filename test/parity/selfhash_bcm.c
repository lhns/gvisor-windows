// A BoringCrypto-shaped library (ADR 0084): redroid 15's libcrypto hashes its own
// text and read-only data when it loads (HMAC-SHA256, a key of 64 zero bytes,
// between the exported BORINGSSL_bcm_text_start/_end and _rodata_start/_end) and
// aborts if the result differs from the value it holds. The fixture builds
// /t/libfakebcm.so, compiled with -fstack-protector-all so its module text has
// `mov %fs:0x28,%reg` sites (a platform that rewrites %fs instructions patches
// them, and the module then hashes differently), and /t/selfhash_main, a dynamic
// program linked against it. Linux does not touch the text: both must pass.
// /t/bad/libfakebcm.so has a changed byte in its module: the check is live, and it
// must fail there (exit 1), natively and under runsc.
#define _GNU_SOURCE
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

// runs /t/selfhash_main with the library from dir and returns its exit status.
static int run(const char* dir) {
  char ld[64];
  snprintf(ld, sizeof ld, "LD_LIBRARY_PATH=%s", dir);
  pid_t pid = fork();
  if (pid == 0) {
    char* const argv[] = {"/t/selfhash_main", NULL};
    char* const envp[] = {ld, NULL};
    execve("/t/selfhash_main", argv, envp);
    _exit(127);
  }
  CHECK(pid > 0, "fork");
  int st = 0;
  CHECK(waitpid(pid, &st, 0) == pid, "waitpid");
  return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

int main(void) {
  int rc = run("/t");
  CHECK(rc == 0, "selfhash_main with the library as built: exit %d, want 0", rc);
  rc = run("/t/bad");
  CHECK(rc == 1, "selfhash_main with a changed module: exit %d, want 1", rc);
  PARITY_DONE();
}
