#define _GNU_SOURCE
// Temporary: finds which bpffs operation crashes the sandbox.
// parity-runsc-flags: --ebpf
#include "ebpf.h"

#define STEP(s) do { printf("step: %s\n", s); } while (0)

int main(void) {
  struct stat st;
  STEP("mount");
  CHECK_OK(mount_bpffs("/tmp/bz"));
  STEP("create");
  int m = map_create(T_HASH, 4, 4, 4, 0);
  STEP("pin a");
  CHECK_OK(obj_pin(m, "/tmp/bz/a"));
  STEP("stat a");
  CHECK_OK(stat("/tmp/bz/a", &st));
  STEP("pin b");
  CHECK_OK(obj_pin(m, "/tmp/bz/b"));
  STEP("chmod b");
  CHECK_OK(chmod("/tmp/bz/b", 0644));
  STEP("get a");
  int g = (int)obj_get("/tmp/bz/a", 0);
  CHECK(g >= 0, "get");
  STEP("unlink a");
  CHECK_OK(unlink("/tmp/bz/a"));
  STEP("mkdir");
  CHECK_OK(mkdir("/tmp/bz/d", 0755));
  STEP("rmdir");
  CHECK_OK(rmdir("/tmp/bz/d"));
  STEP("rename");
  CHECK_OK(rename("/tmp/bz/b", "/tmp/bz/c"));
  STEP("fork");
  pid_t p = fork();
  if (p == 0) _exit(0);
  waitpid(p, NULL, 0);
  STEP("done");
  PARITY_DONE();
}
