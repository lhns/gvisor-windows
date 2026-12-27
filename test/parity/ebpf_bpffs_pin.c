#define _GNU_SOURCE
// bpffs: mount, statfs magic, root mode, pinning maps and CGROUP_DEVICE
// programs, OBJ_GET, stat/chmod/chown/rename/unlink of pins, open(2) on a
// pin (EIO), reserved dots, separate instances, pinning outside bpffs.
// parity-runsc-flags: --ebpf
#include <dirent.h>
#include <sys/statfs.h>

#include "ebpf.h"

static int type_of(int fd) {
  char info[104];
  memset(info, 0, sizeof(info));
  if (obj_info(fd, info, sizeof(info)) < 0) return -1;
  return (int)g32(info, 0);
}
static uint32_t id_of(int fd) {
  char info[104];
  memset(info, 0, sizeof(info));
  if (obj_info(fd, info, sizeof(info)) < 0) return 0;
  return g32(info, 4);
}

static void test_mount(void) {
  CHECK_OK(mount_bpffs("/tmp/b1"));
  struct statfs sf;
  CHECK_OK(statfs("/tmp/b1", &sf));
  CHECK((uint32_t)sf.f_type == BPFFS_MAGIC, "f_type %lx", (long)sf.f_type);
  struct stat st;
  CHECK_OK(stat("/tmp/b1", &st));
  CHECK(st.st_mode == 041777, "root mode %o", st.st_mode);
  CHECK(st.st_uid == 0 && st.st_gid == 0, "root owner %u:%u", st.st_uid, st.st_gid);

  mkdir("/tmp/bmode", 0755);
  CHECK_OK(mount("bpf", "/tmp/bmode", "bpf", 0, "mode=0700"));
  CHECK_OK(stat("/tmp/bmode", &st));
  CHECK(st.st_mode == 041700, "mode= option: %o", st.st_mode);
  CHECK_OK(umount("/tmp/bmode"));
}

static void test_pin_and_get(void) {
  int m = map_create_full(T_HASH, 4, 4, 4, 0, "pinned");
  int p = prog_load_dev("devprog");
  CHECK(m >= 0 && p >= 0, "create map %d prog %d", m, p);
  if (m < 0 || p < 0) return;
  struct stat st;
  CHECK_OK(obj_pin(m, "/tmp/b1/map"));
  CHECK_OK(obj_pin(p, "/tmp/b1/prog"));
  CHECK_ERRNO(obj_pin(m, "/tmp/b1/map"), EEXIST);
  CHECK_ERRNO(obj_pin(m, "/tmp/b1_missing/x"), ENOENT);
  CHECK_ERRNO(obj_pin(m, "/tmp/ebpf_not_in_bpffs"), EPERM);
  CHECK_ERRNO(obj_pin(9999, "/tmp/b1/bad"), EINVAL);
  int nul = open("/dev/null", O_RDONLY);
  CHECK_ERRNO(obj_pin(nul, "/tmp/b1/bad"), EINVAL);
  close(nul);

  CHECK_OK(stat("/tmp/b1/map", &st));
  CHECK(st.st_mode == 0100600, "pin mode %o", st.st_mode);
  CHECK(st.st_uid == 0 && st.st_gid == 0, "pin owner %u:%u", st.st_uid, st.st_gid);
  mode_t old = umask(0200);
  CHECK_OK(obj_pin(m, "/tmp/b1/map_umask"));
  umask(old);
  CHECK_OK(stat("/tmp/b1/map_umask", &st));
  CHECK(st.st_mode == 0100400, "pin mode with umask 0200: %o", st.st_mode);
  CHECK_OK(unlink("/tmp/b1/map_umask"));

  // OBJ_GET returns the same objects.
  int g = (int)obj_get("/tmp/b1/map", 0);
  CHECK(g >= 0, "obj_get map");
  CHECK(type_of(g) == T_HASH && id_of(g) == id_of(m), "map identity: type %d id %u vs %u", type_of(g), id_of(g), id_of(m));
  int gp = (int)obj_get("/tmp/b1/prog", 0);
  CHECK(gp >= 0, "obj_get prog");
  CHECK(type_of(gp) == T_PROG_CGROUP_DEVICE && id_of(gp) == id_of(p), "prog identity");
  CHECK(fcntl(g, F_GETFD) & FD_CLOEXEC, "map fd is close-on-exec");
  CHECK_ERRNO(obj_get("/tmp/b1", 0), EACCES);
  CHECK_ERRNO(obj_get("/tmp/b1/none", 0), ENOENT);
  CHECK_ERRNO(obj_get("/tmp/ebpf_not_in_bpffs", 0), ENOENT);
  CHECK_ERRNO(obj_get("/tmp/b1/map", F_RDONLY | F_WRONLY), EINVAL);
  CHECK_ERRNO(obj_get("/tmp/b1/map", 1u << 30), EINVAL);
  struct attr a;
  memset(&a, 0, sizeof(a));
  p64(&a, 0, (uintptr_t) "/tmp/b1/map");
  p32(&a, 8, 3);  // bpf_fd must be 0 for OBJ_GET
  CHECK_ERRNO(bpf(B_OBJ_GET, &a, ASZ), EINVAL);
  memset(&a, 0, sizeof(a));
  p64(&a, 0, (uintptr_t) "/tmp/b1/map");
  p32(&a, 16, 3);  // path_fd without BPF_F_PATH_FD
  CHECK_ERRNO(bpf(B_OBJ_GET, &a, ASZ), EINVAL);

  // BPF_F_PATH_FD.
  printf("-- step\n");
  int dfd = open("/tmp/b1", O_RDONLY | O_DIRECTORY);
  memset(&a, 0, sizeof(a));
  p64(&a, 0, (uintptr_t) "map");
  p32(&a, 12, 1 << 14);
  p32(&a, 16, dfd);
  int gd = (int)bpf(B_OBJ_GET, &a, ASZ);
  CHECK(gd >= 0, "obj_get with BPF_F_PATH_FD");
  memset(&a, 0, sizeof(a));
  p64(&a, 0, (uintptr_t) "map_at");
  p32(&a, 8, m);
  p32(&a, 12, 1 << 14);
  p32(&a, 16, dfd);
  CHECK_OK(bpf(B_OBJ_PIN, &a, ASZ));
  CHECK_OK(stat("/tmp/b1/map_at", &st));
  CHECK_OK(unlink("/tmp/b1/map_at"));
  close(dfd);

  // open(2) on a pin fails with EIO.
  printf("-- step\n");
  CHECK_ERRNO(open("/tmp/b1/map", O_RDONLY), EIO);
  CHECK_ERRNO(open("/tmp/b1/prog", O_RDWR), EIO);
  CHECK_ERRNO(open("/tmp/b1/new", O_CREAT | O_RDWR, 0600), EACCES);

  // chmod and chown of a pin.
  printf("-- step\n");
  CHECK_OK(chmod("/tmp/b1/map", 0644));
  CHECK_OK(chown("/tmp/b1/map", 1234, 5678));
  CHECK_OK(stat("/tmp/b1/map", &st));
  CHECK(st.st_mode == 0100644 && st.st_uid == 1234 && st.st_gid == 5678, "after chmod/chown: %o %u:%u", st.st_mode, st.st_uid, st.st_gid);
  CHECK_OK(chown("/tmp/b1/map", 0, 0));
  CHECK_OK(chmod("/tmp/b1/map", 0600));

  // rename, RENAME_NOREPLACE and replacing rename.
  printf("-- step\n");
  CHECK_OK(rename("/tmp/b1/map", "/tmp/b1/map2"));
  CHECK_ERRNO(stat("/tmp/b1/map", &st), ENOENT);
  CHECK_ERRNO(syscall(SYS_renameat2, AT_FDCWD, "/tmp/b1/map2", AT_FDCWD, "/tmp/b1/prog", 1 /*NOREPLACE*/), EEXIST);
  CHECK_OK(syscall(SYS_renameat2, AT_FDCWD, "/tmp/b1/map2", AT_FDCWD, "/tmp/b1/map3", 1));
  CHECK_OK(rename("/tmp/b1/map3", "/tmp/b1/prog"));  // replaces the program pin
  int g2 = (int)obj_get("/tmp/b1/prog", 0);
  CHECK(g2 >= 0 && type_of(g2) == T_HASH, "prog pin replaced by the map: type %d", g2 >= 0 ? type_of(g2) : -1);

  // unlink the pin while an fd keeps the object.
  printf("-- step\n");
  uint32_t k = 1, v = 5, out = 0;
  CHECK_OK(unlink("/tmp/b1/prog"));
  CHECK_ERRNO(stat("/tmp/b1/prog", &st), ENOENT);
  CHECK_OK(map_update(g2, &k, &v, 0));
  CHECK_OK(map_lookup(g2, &k, &out));
  CHECK(out == 5, "object alive after unlink");
  CHECK_ERRNO(unlink("/tmp/b1/prog"), ENOENT);

  // reserved dots.
  printf("-- step\n");
  CHECK_ERRNO(obj_pin(m, "/tmp/b1/x.y"), EPERM);
  CHECK_ERRNO(mkdir("/tmp/b1/a.b", 0755), EPERM);
  CHECK_ERRNO(stat("/tmp/b1/x.y", &st), EPERM);
  CHECK_OK(obj_pin(m, "/tmp/b1/dotsrc"));
  CHECK_ERRNO(rename("/tmp/b1/dotsrc", "/tmp/b1/q.r"), EPERM);
  CHECK_OK(unlink("/tmp/b1/dotsrc"));
  close(g);
  close(gp);
  close(g2);
  close(gd);
  close(m);
  close(p);
}

static void test_dirs(void) {
  struct stat st;
  CHECK_OK(stat("/tmp/b1", &st));
  nlink_t root_links = st.st_nlink;
  CHECK_OK(mkdir("/tmp/b1/d", 0755));
  CHECK_OK(stat("/tmp/b1/d", &st));
  CHECK(st.st_mode == 040755 && st.st_nlink == 2, "mkdir: mode %o nlink %lu", st.st_mode, (unsigned long)st.st_nlink);
  CHECK_OK(stat("/tmp/b1", &st));
  CHECK(st.st_nlink == root_links + 1, "parent nlink %lu vs %lu", (unsigned long)st.st_nlink, (unsigned long)root_links);
  CHECK_ERRNO(mkdir("/tmp/b1/d", 0755), EEXIST);
  CHECK_ERRNO(mkdir("/tmp/b1/nodir/d", 0755), ENOENT);

  int m = map_create(T_ARRAY, 4, 4, 2, 0);
  CHECK(m >= 0, "array create");
  CHECK_OK(obj_pin(m, "/tmp/b1/d/pin"));
  CHECK_ERRNO(rmdir("/tmp/b1/d"), ENOTEMPTY);
  CHECK_OK(rename("/tmp/b1/d/pin", "/tmp/b1/pin_up"));
  CHECK_OK(rename("/tmp/b1/pin_up", "/tmp/b1/d/pin_down"));
  DIR* dir = opendir("/tmp/b1/d");
  int n = 0;
  struct dirent* e;
  while (dir && (e = readdir(dir))) {
    if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) {
      CHECK(strcmp(e->d_name, "pin_down") == 0, "readdir entry %s", e->d_name);
      n++;
    }
  }
  if (dir) closedir(dir);
  CHECK(n == 1, "readdir count %d", n);
  CHECK_OK(unlink("/tmp/b1/d/pin_down"));
  CHECK_OK(rmdir("/tmp/b1/d"));
  CHECK_ERRNO(stat("/tmp/b1/d", &st), ENOENT);
  close(m);
}

static void test_instances(void) {
  CHECK_OK(mount_bpffs("/tmp/b2"));
  int m = map_create(T_ARRAY, 4, 4, 2, 0);
  CHECK(m >= 0, "array create");
  CHECK_OK(obj_pin(m, "/tmp/b1/shared_name"));
  struct stat st;
  CHECK_ERRNO(stat("/tmp/b2/shared_name", &st), ENOENT);
  CHECK_OK(obj_pin(m, "/tmp/b2/shared_name"));
  CHECK_ERRNO(rename("/tmp/b1/shared_name", "/tmp/b2/other"), EXDEV);
  close(m);
}

int main(void) {
  printf("== test_mount\n");
  test_mount();
  printf("== test_pin_and_get\n");
  test_pin_and_get();
  printf("== test_dirs\n");
  test_dirs();
  printf("== test_instances\n");
  test_instances();
  PARITY_DONE();
}
