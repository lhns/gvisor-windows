#define _GNU_SOURCE
// What crun does to a cgroup that already has device programs (podman
// update, a restart): BPF_PROG_QUERY, BPF_PROG_GET_FD_BY_ID on the ids, an
// attach with BPF_F_ALLOW_MULTI|BPF_F_REPLACE when there is one program,
// otherwise an attach with BPF_F_ALLOW_MULTI and a detach of every old id
// (BPF_PROG_GET_FD_BY_ID, BPF_PROG_DETACH). Programs keep a lifetime of their
// own: they stay queryable with every fd closed and are gone (ENOENT) after
// the detach. BPF_OBJ_GET_INFO_BY_FD works on the fd that GET_FD_BY_ID gives.
// parity-runsc-flags: --in-sandbox-cgroup=v2
#include <linux/capability.h>
#include <sys/mount.h>

#include "ebpf.h"

#define AT_DEVICE 6
#define F_REPLACE 4
#define PT_CGROUP_DEVICE 15
#define B_PROG_GET_FD_BY_ID 13

static long prog_get_fd_by_id(uint32_t id, uint32_t open_flags) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, id);
  p32(&a, 8, open_flags);
  return bpf(B_PROG_GET_FD_BY_ID, &a, ASZ);
}

// BPF_PROG_ATTACH with replace_bpf_fd (offset 16).
static long attach_replace(int target, int prog, uint32_t atype, uint32_t flags, int replace_fd) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, target);
  p32(&a, 4, prog);
  p32(&a, 8, atype);
  p32(&a, 12, flags);
  p32(&a, 16, replace_fd);
  return bpf(B_PROG_ATTACH, &a, ASZ);
}

static int cg_open(const char* path) { return open(path, O_RDONLY | O_DIRECTORY); }

// The attached ids of the device slot; returns the count.
static uint32_t dev_ids(int cg, uint32_t* ids) {
  uint32_t cnt = 8, flags = 0;
  memset(ids, 0, 8 * sizeof(uint32_t));
  if (prog_query(cg, AT_DEVICE, ids, &cnt, &flags) < 0) return 99;
  return cnt;
}

// The id and type of a program fd, from BPF_OBJ_GET_INFO_BY_FD.
static int info_of(int fd, uint32_t* id, uint32_t* type) {
  char info[PROG_INFO_LEN];
  if (prog_info(fd, info) < 0) return -1;
  *type = g32(info, 0);
  *id = g32(info, 4);
  return 0;
}

// crun's remove_all_progs: GET_FD_BY_ID, then DETACH, ENOENT meaning gone.
static void remove_prog(int cg, uint32_t id) {
  int fd = (int)prog_get_fd_by_id(id, 0);
  CHECK(fd >= 0, "remove: get_fd_by_id(%u) failed: errno %d", id, errno);
  if (fd < 0) return;
  CHECK_OK(prog_detach(cg, fd, AT_DEVICE));
  close(fd);
}

int main(void) {
  CHECK_OK(mkdir("/tmp/cg", 0755));
  CHECK_OK(mount("cgroup2", "/tmp/cg", "cgroup2", 0, NULL));
  CHECK_OK(mkdir("/tmp/cg/u", 0755));
  int cg = cg_open("/tmp/cg/u");
  CHECK(cg >= 0, "cgroup fd");
  if (cg < 0) PARITY_DONE();

  // Program A, attached with ALLOW_MULTI as crun does.
  int a = prog_load_dev("crun_a");
  CHECK(a >= 0, "load A: errno %d", errno);
  if (a < 0) PARITY_DONE();
  CHECK_OK(prog_attach(cg, a, AT_DEVICE, F_ALLOW_MULTI));
  close(a);

  uint32_t ids[8];
  CHECK(dev_ids(cg, ids) == 1, "one program after the attach");
  uint32_t id_a = ids[0];
  CHECK(id_a != 0, "query reports an id");
  if (id_a == 0) PARITY_DONE();

  // crun update, one program: GET_FD_BY_ID, then attach B replacing it.
  int fd_a = (int)prog_get_fd_by_id(id_a, 0);
  CHECK(fd_a >= 0, "get_fd_by_id(A): errno %d", errno);
  if (fd_a < 0) PARITY_DONE();
  uint32_t got_id = 0, got_type = 0;
  CHECK_OK(info_of(fd_a, &got_id, &got_type));
  CHECK(got_id == id_a, "info id %u, want %u", got_id, id_a);
  CHECK(got_type == PT_CGROUP_DEVICE, "info type %u", got_type);

  int b = prog_load_dev("crun_b");
  CHECK(b >= 0, "load B");
  if (b < 0) PARITY_DONE();
  CHECK_OK(attach_replace(cg, b, AT_DEVICE, F_ALLOW_MULTI | F_REPLACE, fd_a));
  close(fd_a);
  uint32_t id_b = prog_id(b);
  CHECK(id_b != 0 && id_b != id_a, "B has its own id");
  CHECK(dev_ids(cg, ids) == 1 && ids[0] == id_b, "after replace: B only (%u)", ids[0]);
  // A was released with the replace and nothing else holds it.
  CHECK_ERRNO(prog_get_fd_by_id(id_a, 0), ENOENT);
  close(b);

  // crun update, the other path: attach C, then remove every old id.
  int c = prog_load_dev("crun_c");
  CHECK(c >= 0, "load C");
  if (c < 0) PARITY_DONE();
  uint32_t old_ids[8];
  uint32_t n_old = dev_ids(cg, old_ids);
  CHECK(n_old == 1, "one old program");
  CHECK_OK(prog_attach(cg, c, AT_DEVICE, F_ALLOW_MULTI));
  uint32_t id_c = prog_id(c);
  CHECK(dev_ids(cg, ids) == 2, "two programs with C");
  for (uint32_t i = 0; i < n_old && i < 8; i++) remove_prog(cg, old_ids[i]);
  CHECK(dev_ids(cg, ids) == 1 && ids[0] == id_c, "after remove_all_progs: C only (%u)", ids[0]);
  close(c);

  // Every fd closed: C stays attached, queryable and reachable by id.
  CHECK(dev_ids(cg, ids) == 1 && ids[0] == id_c, "C still attached");
  int fd_c = (int)prog_get_fd_by_id(id_c, 0);
  CHECK(fd_c >= 0, "get_fd_by_id(C) with no fd open: errno %d", errno);
  if (fd_c >= 0) {
    CHECK_OK(info_of(fd_c, &got_id, &got_type));
    CHECK(got_id == id_c && got_type == PT_CGROUP_DEVICE, "info of C: %u %u", got_id, got_type);
    char info[PROG_INFO_LEN];
    CHECK_OK(prog_info(fd_c, info));
    CHECK(strncmp(info + 64, "crun_c", 16) == 0, "info name %.16s", info + 64);
    CHECK(g32(info, 48) == 0, "info created_by_uid %u", g32(info, 48));
    CHECK((info[84] & 1) != 0, "info gpl_compatible");
    CHECK(g32(info, 20) == 16, "info xlated_prog_len %u", g32(info, 20));
    // Informational: what the native kernel reports for the rest.
    printf("info: jited_prog_len %u load_time %llu nr_map_ids %u nr_jited_ksyms %u\n", g32(info, 16),
           (unsigned long long)g64(info, 40), g32(info, 52), g32(info, 104));
    close(fd_c);
  }

  // Argument rules.
  CHECK_ERRNO(prog_get_fd_by_id(id_c, 1), EINVAL);
  CHECK_ERRNO(prog_get_fd_by_id(0x7fff0000, 0), ENOENT);

  // Without CAP_SYS_ADMIN: EPERM (the id is valid).
  pid_t pid = fork();
  if (pid == 0) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    memset(d, 0, sizeof(d));
    if (syscall(SYS_capset, &h, d) < 0) _exit(100);
    long r = prog_get_fd_by_id(id_c, 0);
    _exit(r < 0 ? errno : 0);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == EPERM, "unprivileged get_fd_by_id: status %d", st);

  // Detach C (by fd, as crun does) and close everything: the program is gone.
  remove_prog(cg, id_c);
  CHECK(dev_ids(cg, ids) == 0, "nothing attached");
  CHECK_ERRNO(prog_get_fd_by_id(id_c, 0), ENOENT);

  close(cg);
  rmdir("/tmp/cg/u");
  umount("/tmp/cg");
  PARITY_DONE();
}
