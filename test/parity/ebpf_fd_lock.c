#define _GNU_SOURCE
// Record locks on bpf map and prog fds. On Linux they are anon-inode files and
// all share one inode, so one lock space: Android's bpfLock takes an OFD write
// lock at l_start = map id on a map fd. Covers OFD, POSIX and flock locks, map
// vs map, map vs prog, and the fcntl access-mode check (EBADF).
// parity-runsc-flags: --ebpf
#include <sys/file.h>

#include "ebpf.h"

static int lockfd(int fd, int cmd, int type, off_t start, off_t len) {
  struct flock fl;
  memset(&fl, 0, sizeof(fl));
  fl.l_type = type;
  fl.l_whence = SEEK_SET;
  fl.l_start = start;
  fl.l_len = len;
  return fcntl(fd, cmd, &fl);
}

static void test_ofd(int a1, int a2, int b1, int p1) {
  CHECK_OK(lockfd(a1, F_OFD_SETLK, F_WRLCK, 5, 1));
  CHECK_ERRNO(lockfd(a2, F_OFD_SETLK, F_WRLCK, 5, 1), EAGAIN);
  CHECK_OK(lockfd(a2, F_OFD_SETLK, F_WRLCK, 6, 1));

  struct flock fl;
  memset(&fl, 0, sizeof(fl));
  fl.l_type = F_WRLCK;
  fl.l_whence = SEEK_SET;
  fl.l_start = 5;
  fl.l_len = 1;
  CHECK_OK(fcntl(a2, F_OFD_GETLK, &fl));
  CHECK(fl.l_type == F_WRLCK && fl.l_start == 5 && fl.l_len == 1 && fl.l_pid == -1,
        "getlk: type %d start %ld len %ld pid %d", fl.l_type, (long)fl.l_start, (long)fl.l_len, fl.l_pid);
  memset(&fl, 0, sizeof(fl));
  fl.l_type = F_WRLCK;
  fl.l_whence = SEEK_SET;
  fl.l_start = 7;
  fl.l_len = 1;
  CHECK_OK(fcntl(a2, F_OFD_GETLK, &fl));
  CHECK(fl.l_type == F_UNLCK, "getlk free range: type %d", fl.l_type);

  // Same range on another map and on a prog fd: one shared lock space.
  CHECK_ERRNO(lockfd(b1, F_OFD_SETLK, F_WRLCK, 5, 1), EAGAIN);
  CHECK_ERRNO(lockfd(p1, F_OFD_SETLK, F_WRLCK, 5, 1), EAGAIN);
  CHECK_OK(lockfd(b1, F_OFD_SETLK, F_WRLCK, 8, 1));
  CHECK_ERRNO(lockfd(p1, F_OFD_SETLK, F_WRLCK, 8, 1), EAGAIN);
  CHECK_OK(lockfd(b1, F_OFD_SETLK, F_UNLCK, 8, 1));
  CHECK_OK(lockfd(p1, F_OFD_SETLK, F_WRLCK, 8, 1));
  CHECK_OK(lockfd(p1, F_OFD_SETLK, F_UNLCK, 8, 1));

  // Read locks share and block writers.
  CHECK_OK(lockfd(a1, F_OFD_SETLK, F_RDLCK, 20, 1));
  CHECK_OK(lockfd(a2, F_OFD_SETLK, F_RDLCK, 20, 1));
  CHECK_ERRNO(lockfd(b1, F_OFD_SETLK, F_WRLCK, 20, 1), EAGAIN);

  // Unlock and close both release.
  CHECK_OK(lockfd(a1, F_OFD_SETLK, F_UNLCK, 5, 1));
  CHECK_OK(lockfd(a2, F_OFD_SETLK, F_WRLCK, 5, 1));
  CHECK_OK(lockfd(a2, F_OFD_SETLK, F_UNLCK, 5, 1));
  CHECK_OK(lockfd(a1, F_OFD_SETLK, F_WRLCK, 9, 1));
  CHECK_ERRNO(lockfd(b1, F_OFD_SETLK, F_WRLCK, 9, 1), EAGAIN);
  close(a1);
  CHECK_OK(lockfd(b1, F_OFD_SETLK, F_WRLCK, 9, 1));
  CHECK_ERRNO(lockfd(a2, F_OFD_SETLK, F_WRLCK, 9, 1), EAGAIN);
}

static void test_access_mode(void) {
  int ro = (int)obj_get("/tmp/bl/mapa", F_RDONLY);
  int wo = (int)obj_get("/tmp/bl/mapa", F_WRONLY);
  CHECK(ro >= 0 && wo >= 0, "obj_get ro %d wo %d", ro, wo);
  if (ro < 0 || wo < 0) return;
  CHECK_ERRNO(lockfd(ro, F_OFD_SETLK, F_WRLCK, 30, 1), EBADF);
  CHECK_OK(lockfd(ro, F_OFD_SETLK, F_RDLCK, 30, 1));
  CHECK_ERRNO(lockfd(wo, F_OFD_SETLK, F_RDLCK, 31, 1), EBADF);
  CHECK_OK(lockfd(wo, F_OFD_SETLK, F_WRLCK, 31, 1));
  close(ro);
  close(wo);
}

static void test_flock(int a2, int b1) {
  CHECK_OK(flock(a2, LOCK_EX));
  CHECK_ERRNO(flock(b1, LOCK_EX | LOCK_NB), EWOULDBLOCK);
  CHECK_OK(flock(a2, LOCK_UN));
  CHECK_OK(flock(b1, LOCK_EX | LOCK_NB));
  CHECK_OK(flock(b1, LOCK_UN));
}

static void test_posix(int a2, int b1) {
  CHECK_OK(lockfd(a2, F_SETLK, F_WRLCK, 40, 1));
  pid_t pid = fork();
  if (pid == 0) {
    int r = lockfd(b1, F_SETLK, F_WRLCK, 40, 1);
    int e1 = errno;
    int r2 = lockfd(b1, F_SETLK, F_WRLCK, 41, 1);
    _exit((r == -1 && (e1 == EAGAIN || e1 == EACCES) && r2 == 0) ? 0 : 1);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child POSIX lock conflict: status %x", st);
}

int main(void) {
  CHECK_OK(mount_bpffs("/tmp/bl"));
  int ma = map_create(T_ARRAY, 4, 4, 2, 0);
  int mb = map_create(T_ARRAY, 4, 4, 2, 0);
  int pr = prog_load_dev("lockprog");
  CHECK(ma >= 0 && mb >= 0 && pr >= 0, "create %d %d %d", ma, mb, pr);
  if (ma < 0 || mb < 0 || pr < 0) PARITY_DONE();
  CHECK_OK(obj_pin(ma, "/tmp/bl/mapa"));
  CHECK_OK(obj_pin(mb, "/tmp/bl/mapb"));
  CHECK_OK(obj_pin(pr, "/tmp/bl/prog"));
  int a1 = (int)obj_get("/tmp/bl/mapa", 0);
  int a2 = (int)obj_get("/tmp/bl/mapa", 0);
  int b1 = (int)obj_get("/tmp/bl/mapb", 0);
  int p1 = (int)obj_get("/tmp/bl/prog", 0);
  CHECK(a1 >= 0 && a2 >= 0 && b1 >= 0 && p1 >= 0, "obj_get %d %d %d %d", a1, a2, b1, p1);
  if (a1 < 0 || a2 < 0 || b1 < 0 || p1 < 0) PARITY_DONE();
  printf("== ofd\n");
  test_ofd(a1, a2, b1, p1);
  printf("== access mode\n");
  test_access_mode();
  printf("== flock\n");
  test_flock(a2, b1);
  printf("== posix\n");
  test_posix(a2, b1);
  PARITY_DONE();
}
