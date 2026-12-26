#define _GNU_SOURCE
// bpffs and bpf(2) for a dropped uid (fork + setresuid): pin owner and mode,
// the sticky root directory, OBJ_GET permission against file_flags (0600 pin:
// EACCES; 0644 pin: RDONLY get works, RDWR and WRONLY get do not), element
// commands on inherited fds, and that MAP_CREATE and PROG_LOAD are denied.
// parity-runsc-flags: --ebpf
#include <sys/stat.h>

#include "ebpf.h"

static int sysctl_value(void) {
  char b[16] = {0};
  int fd = open("/proc/sys/kernel/unprivileged_bpf_disabled", O_RDONLY);
  if (fd < 0) return -1;
  if (read(fd, b, sizeof(b) - 1) <= 0) b[0] = 0;
  close(fd);
  return atoi(b);
}

static void child(int m) {
  struct stat st;
  if (setresgid(1000, 1000, 1000) < 0 || setresuid(1000, 1000, 1000) < 0) {
    printf("setres[ug]id failed\n");
    _exit(2);
  }
  CHECK_ERRNO(obj_get("/tmp/bu/m600", 0), EACCES);
  CHECK_ERRNO(obj_get("/tmp/bu/m600", F_RDONLY), EACCES);
  CHECK_ERRNO(obj_get("/tmp/bu/m644", 0), EACCES);
  CHECK_ERRNO(obj_get("/tmp/bu/m644", F_WRONLY), EACCES);
  int ro = (int)obj_get("/tmp/bu/m644", F_RDONLY);
  CHECK(ro >= 0, "rdonly get of a 0644 pin");
  if (ro >= 0) {
    uint32_t k = 1, v = 2, out = 0;
    CHECK_ERRNO(map_update(ro, &k, &v, 0), EPERM);
    CHECK_OK(map_update(m, &k, &v, 0));  // the inherited read-write fd works unprivileged
    CHECK_OK(map_lookup(ro, &k, &out));
    CHECK(out == 2, "lookup through the rdonly fd: %u", out);
  }

  CHECK_OK(obj_pin(m, "/tmp/bu/mine"));
  CHECK_OK(stat("/tmp/bu/mine", &st));
  CHECK(st.st_mode == 0100600 && st.st_uid == 1000 && st.st_gid == 1000, "pin by uid 1000: %o %u:%u", st.st_mode, st.st_uid, st.st_gid);
  CHECK_ERRNO(unlink("/tmp/bu/m644"), EPERM);  // sticky directory, other user's pin
  CHECK_ERRNO(rename("/tmp/bu/m644", "/tmp/bu/stolen"), EPERM);
  CHECK_OK(rename("/tmp/bu/mine", "/tmp/bu/mine2"));
  CHECK_OK(unlink("/tmp/bu/mine2"));
  CHECK_ERRNO(chmod("/tmp/bu/m644", 0666), EPERM);

  int sys = sysctl_value();
  if (sys == 0) {
    int f = map_create(T_HASH, 4, 4, 2, 0);
    CHECK(f >= 0, "unprivileged map_create with the sysctl at 0");
    if (f >= 0) close(f);
  } else {
    CHECK_ERRNO(map_create(T_HASH, 4, 4, 2, 0), EPERM);
  }
  CHECK_ERRNO(map_create(T_DEVMAP_HASH, 4, 4, 2, 0), EPERM);
  CHECK_ERRNO(prog_load_dev("x"), EPERM);
  CHECK_ERRNO(open("/proc/sys/kernel/unprivileged_bpf_disabled", O_WRONLY), EACCES);
  fflush(stdout);
  _exit(parity_failed ? 1 : 0);
}

int main(void) {
  CHECK_OK(mount_bpffs("/tmp/bu"));
  int m = map_create(T_HASH, 4, 4, 4, 0);
  CHECK(m >= 0, "map_create");
  if (m < 0) PARITY_DONE();
  CHECK_OK(obj_pin(m, "/tmp/bu/m600"));
  CHECK_OK(obj_pin(m, "/tmp/bu/m644"));
  CHECK_OK(chmod("/tmp/bu/m644", 0644));
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) child(m);
  int status = 0;
  waitpid(pid, &status, 0);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "child status %#x", status);
  PARITY_DONE();
}
