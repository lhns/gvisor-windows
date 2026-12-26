#define _GNU_SOURCE
// Map fd access modes: map_flags BPF_F_RDONLY/WRONLY at creation and
// file_flags at OBJ_GET decide which element commands the fd may use (EPERM
// otherwise); both flags together are EINVAL.
// parity-runsc-flags: --ebpf
#include "ebpf.h"

static void access_set(int fd, int can_read, int can_write, const char* what) {
  uint32_t k = 1, v = 9, out = 0, next = 0;
  long r;
  r = map_update(fd, &k, &v, 0);
  CHECK(can_write ? r == 0 : (r == -1 && errno == EPERM), "%s: update r=%ld errno=%d", what, r, errno);
  r = map_delete(fd, &k);
  CHECK(can_write ? r == 0 : (r == -1 && errno == EPERM), "%s: delete r=%ld errno=%d", what, r, errno);
  if (can_write) CHECK_OK(map_update(fd, &k, &v, 0));
  r = map_lookup(fd, &k, &out);
  if (can_read) {
    CHECK(r == 0 || (r == -1 && errno == ENOENT), "%s: lookup r=%ld errno=%d", what, r, errno);
  } else {
    CHECK(r == -1 && errno == EPERM, "%s: lookup r=%ld errno=%d", what, r, errno);
  }
  r = map_next(fd, NULL, &next);
  if (can_read) {
    CHECK(r == 0 || (r == -1 && errno == ENOENT), "%s: next r=%ld errno=%d", what, r, errno);
  } else {
    CHECK(r == -1 && errno == EPERM, "%s: next r=%ld errno=%d", what, r, errno);
  }
}

static int accmode(int fd) { return fcntl(fd, F_GETFL) & O_ACCMODE; }

int main(void) {
  CHECK_ERRNO(map_create(T_HASH, 4, 4, 4, F_RDONLY | F_WRONLY), EINVAL);

  int rw = map_create(T_HASH, 4, 4, 4, 0);
  int ro = map_create(T_HASH, 4, 4, 4, F_RDONLY);
  int wo = map_create(T_HASH, 4, 4, 4, F_WRONLY);
  CHECK(rw >= 0 && ro >= 0 && wo >= 0, "creates %d %d %d", rw, ro, wo);
  if (rw < 0 || ro < 0 || wo < 0) PARITY_DONE();
  CHECK(accmode(rw) == O_RDWR && accmode(ro) == O_RDONLY && accmode(wo) == O_WRONLY, "access modes %d %d %d", accmode(rw), accmode(ro), accmode(wo));
  access_set(rw, 1, 1, "rdwr");
  access_set(ro, 1, 0, "rdonly");
  access_set(wo, 0, 1, "wronly");

  char info[88];
  memset(info, 0, sizeof(info));
  CHECK_OK(obj_info(ro, info, sizeof(info)));
  CHECK((g32(info, 20) & (F_RDONLY | F_WRONLY)) == 0, "access bits are not kept in map_flags: %#x", g32(info, 20));
  memset(info, 0, sizeof(info));
  CHECK_OK(obj_info(wo, info, sizeof(info)));  // info needs no access
  CHECK((g32(info, 20) & (F_RDONLY | F_WRONLY)) == 0, "access bits are not kept in map_flags: %#x", g32(info, 20));

  // OBJ_GET with file_flags narrows an fd of a read-write map.
  CHECK_OK(mount_bpffs("/tmp/bacc"));
  CHECK_OK(obj_pin(rw, "/tmp/bacc/m"));
  int gro = (int)obj_get("/tmp/bacc/m", F_RDONLY);
  int gwo = (int)obj_get("/tmp/bacc/m", F_WRONLY);
  int grw = (int)obj_get("/tmp/bacc/m", 0);
  CHECK(gro >= 0 && gwo >= 0 && grw >= 0, "obj_get %d %d %d", gro, gwo, grw);
  if (gro >= 0 && gwo >= 0 && grw >= 0) {
    CHECK(accmode(gro) == O_RDONLY && accmode(gwo) == O_WRONLY && accmode(grw) == O_RDWR, "get access modes");
    access_set(grw, 1, 1, "get rdwr");
    access_set(gro, 1, 0, "get rdonly");
    access_set(gwo, 0, 1, "get wronly");
  }
  PARITY_DONE();
}
