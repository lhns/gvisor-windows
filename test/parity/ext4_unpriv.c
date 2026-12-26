// ext4 mounts without privilege (ADR 0078), natively decided. ext4 is not
// FS_USERNS_MOUNT: mount(2) needs CAP_SYS_ADMIN in the initial user namespace,
// so root of a user namespace gets EPERM too. A mount that root made earlier is
// visible inside, but ordinary permission checks apply, and the owner (uid 0) is
// unmapped in a user namespace. Image: ext4_unpriv.fixture.sh, in /t.
#define _GNU_SOURCE
#include <sys/mount.h>

#include "loop_util.h"
#include "unpriv_util.h"

#define D "/tmp/ud"

static char dev[64];

static void body(void) {
  OP(EPERM, mount(dev, "/mnt/second", "ext4", MS_RDONLY, ""));
  // The root's mount of the same image stays readable per ordinary rules.
  char b[16];
  int fd = open("/mnt/ext/dir/public", O_RDONLY);
  OP(0, fd);
  CHECK(read(fd, b, sizeof b) == 6, "read public");
  close(fd);
  OP(W(EACCES, 0, EACCES), open("/mnt/ext/dir/private", O_RDONLY));
  struct stat st;
  OP(0, stat("/mnt/ext/dir/private", &st));
  printf("OBS %-6s private owner %u:%u mode %o\n", leg_name[leg], st.st_uid, st.st_gid, st.st_mode & 07777);
}

int main(void) {
  CHECK_OK(mkdir(D, 0755));
  CHECK_OK(mount("tmpfs", D, "tmpfs", 0, ""));
  CHECK_OK(mknod(D "/ctl", S_IFCHR | 0666, makedev(10, 237)));
  int c = open(D "/ctl", O_RDWR);
  CHECK_OK(c);
  if (c < 0) PARITY_DONE();
  int idx = 70;
  CHECK(ioctl(c, LOOP_CTL_ADD, idx) == idx, "add");
  snprintf(dev, sizeof dev, D "/loop%d", idx);
  CHECK_OK(mknod(dev, S_IFBLK | 0666, makedev(7, idx)));
  int bd = open(dev, O_RDWR);
  CHECK_OK(bd);
  int back = open("/t/ext4_unpriv.img", O_RDONLY);
  CHECK_OK(back);
  CHECK_OK(lu_configure(bd, back, 0, 0, LO_FLAGS_READ_ONLY, 0, "ext4_unpriv.img"));
  close(back);
  mkdir("/mnt", 0755);
  CHECK_OK(mkdir("/mnt/ext", 0755));
  CHECK_OK(mkdir("/mnt/second", 0755));
  CHECK_OK(mount(dev, "/mnt/ext", "ext4", MS_RDONLY, ""));
  for (int l = 0; l < NLEGS; l++) run_leg(l, body);
  umount("/mnt/ext");
  ioctl(bd, LOOP_CLR_FD, 0);
  close(bd);
  for (int t = 0; t < 100 && ioctl(c, LOOP_CTL_REMOVE, idx) < 0; t++) usleep(20000);
  PARITY_DONE();
}
