#define _GNU_SOURCE
// BPF_OBJ_GET_INFO_BY_FD for maps and a CGROUP_DEVICE program: type, sizes,
// flags, name, distinct non-zero IDs, tag, creator uid, and the info_len rules
// (shorter copies a prefix, longer needs a zero tail, the length is written
// back).
// parity-runsc-flags: --ebpf
#include "ebpf.h"

static void test_map(void) {
  int a = map_create_full(T_HASH, 4, 8, 16, 0, "map.a_1");
  int b = map_create_full(T_ARRAY, 4, 12, 3, 0, "map_b");
  CHECK(a >= 0 && b >= 0, "creates");
  if (a < 0 || b < 0) return;
  char ia[88], ib[88];
  memset(ia, 0, sizeof(ia));  // the kernel echoes the input bytes it does not set
  memset(ib, 0, sizeof(ib));
  CHECK_OK(obj_info(a, ia, sizeof(ia)));
  CHECK_OK(obj_info(b, ib, sizeof(ib)));
  CHECK(g32(ia, 0) == T_HASH && g32(ib, 0) == T_ARRAY, "types %u %u", g32(ia, 0), g32(ib, 0));
  CHECK(g32(ia, 4) != 0 && g32(ib, 4) != 0 && g32(ia, 4) != g32(ib, 4), "ids %u %u", g32(ia, 4), g32(ib, 4));
  CHECK(g32(ia, 8) == 4 && g32(ia, 12) == 8 && g32(ia, 16) == 16 && g32(ia, 20) == 0, "hash sizes %u %u %u flags %u", g32(ia, 8), g32(ia, 12), g32(ia, 16), g32(ia, 20));
  CHECK(g32(ib, 8) == 4 && g32(ib, 12) == 12 && g32(ib, 16) == 3, "array sizes");
  CHECK(strcmp(ia + 24, "map.a_1") == 0 && strcmp(ib + 24, "map_b") == 0, "names '%s' '%s'", ia + 24, ib + 24);
  CHECK(g32(ia, 40) == 0, "ifindex %u", g32(ia, 40));
  CHECK(g64(ia, 80) == 0, "map_extra");

  // info_len rules.
  char buf[512];
  struct attr at;
  memset(buf, 0xaa, sizeof(buf));
  memset(&at, 0, sizeof(at));
  p32(&at, 0, a);
  p32(&at, 4, 8);
  p64(&at, 8, (uintptr_t)buf);
  CHECK_OK(bpf(B_OBJ_GET_INFO_BY_FD, &at, ASZ));
  CHECK(g32(buf, 0) == T_HASH && (unsigned char)buf[8] == 0xaa, "only the first 8 bytes are copied");
  CHECK(g32(at.b, 4) == 8, "info_len written back: %u", g32(at.b, 4));
  memset(buf, 0, sizeof(buf));
  memset(&at, 0, sizeof(at));
  p32(&at, 0, a);
  p32(&at, 4, 512);
  p64(&at, 8, (uintptr_t)buf);
  CHECK_OK(bpf(B_OBJ_GET_INFO_BY_FD, &at, ASZ));
  CHECK(g32(at.b, 4) >= 88 && g32(at.b, 4) < 512, "info_len with a zero tail: %u", g32(at.b, 4));
  buf[500] = 1;
  p32(&at, 4, 512);
  CHECK_ERRNO(bpf(B_OBJ_GET_INFO_BY_FD, &at, ASZ), E2BIG);
  CHECK_ERRNO(obj_info(9999, buf, 8), EBADFD);
  int nul = open("/dev/null", O_RDONLY);
  CHECK_ERRNO(obj_info(nul, buf, 8), EINVAL);
  close(nul);
  memset(&at, 0, sizeof(at));
  p32(&at, 0, a);
  at.b[20] = 1;  // after the command's last field
  CHECK_ERRNO(bpf(B_OBJ_GET_INFO_BY_FD, &at, ASZ), EINVAL);
  close(a);
  close(b);
}

static void test_prog(void) {
  int p1 = prog_load_dev("devprog.1");
  int p2 = prog_load_dev("devprog.1");
  CHECK(p1 >= 0 && p2 >= 0, "prog loads");
  if (p1 < 0 || p2 < 0) return;
  char i1[104], i2[104];
  memset(i1, 0, sizeof(i1));
  memset(i2, 0, sizeof(i2));
  CHECK_OK(obj_info(p1, i1, sizeof(i1)));
  CHECK_OK(obj_info(p2, i2, sizeof(i2)));
  CHECK(g32(i1, 0) == T_PROG_CGROUP_DEVICE, "type %u", g32(i1, 0));
  CHECK(g32(i1, 4) != 0 && g32(i2, 4) != 0 && g32(i1, 4) != g32(i2, 4), "ids %u %u", g32(i1, 4), g32(i2, 4));
  CHECK(memcmp(i1 + 8, i2 + 8, 8) == 0, "same program, same tag");
  static const unsigned char want_tag[8] = {0xb1, 0x14, 0x59, 0xa0, 0xe1, 0x1c, 0xa1, 0x4c};  // first 8 bytes of sha256 of the 16 instruction bytes
  CHECK(memcmp(i1 + 8, want_tag, 8) == 0, "tag");
  printf("tag: ");
  for (int i = 0; i < 8; i++) printf("%02x", (unsigned char)i1[8 + i]);
  printf("\n");
  CHECK(g32(i1, 20) == 16, "xlated_prog_len %u", g32(i1, 20));
  CHECK(g64(i1, 40) != 0, "load_time");
  CHECK(g32(i1, 48) == 0, "created_by_uid %u", g32(i1, 48));
  CHECK(g32(i1, 52) == 0, "nr_map_ids %u", g32(i1, 52));
  CHECK(strcmp(i1 + 64, "devprog.1") == 0, "name '%s'", i1 + 64);
  CHECK(g32(i1, 84) & 1, "gpl_compatible");
  close(p1);
  close(p2);
}

int main(void) {
  test_map();
  test_prog();
  PARITY_DONE();
}
