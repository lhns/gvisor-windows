#define _GNU_SOURCE
// eBPF map creation rules and the bpf(2) attr checks: unknown command and map
// type (EINVAL), attr size (E2BIG), non-zero bytes after a command's last
// field (EINVAL), DEVMAP_HASH (reported flags, ifindex values) and RINGBUF
// (create rules, ENOTSUPP element operations).
// parity-runsc-flags: --ebpf
#include <net/if.h>

#include "ebpf.h"

static char big[8192] __attribute__((aligned(8)));

static void test_attr_checks(void) {
  struct attr a;
  memset(&a, 0, sizeof(a));
  CHECK_ERRNO(bpf(200, &a, ASZ), EINVAL);          // unknown command
  CHECK_ERRNO(map_create(200, 4, 4, 4, 0), EINVAL);  // unknown map type
  CHECK_ERRNO(map_create(0, 4, 4, 4, 0), EINVAL);    // BPF_MAP_TYPE_UNSPEC

  // size above PAGE_SIZE, and a non-zero byte past the union.
  CHECK_ERRNO(syscall(__NR_bpf, B_MAP_CREATE, big, 5000), E2BIG);
  memset(big, 0, sizeof(big));
  *(uint32_t*)(big + 0) = T_ARRAY;
  *(uint32_t*)(big + 4) = 4;
  *(uint32_t*)(big + 8) = 4;
  *(uint32_t*)(big + 12) = 2;
  int fd = (int)syscall(__NR_bpf, B_MAP_CREATE, big, 4096);  // zero tail: fine
  CHECK(fd >= 0, "create with a 4096-byte attr");
  if (fd >= 0) close(fd);
  big[4095] = 1;
  CHECK_ERRNO(syscall(__NR_bpf, B_MAP_CREATE, big, 4096), E2BIG);
  big[4095] = 0;

  // A byte after the command's last field: lookup ends at flags (32), obj at
  // path_fd (20), map_create far below 120.
  fd = map_create(T_ARRAY, 4, 4, 2, 0);
  CHECK(fd >= 0, "array create");
  if (fd < 0) return;
  uint32_t k = 0, v = 0;
  memset(&a, 0, sizeof(a));
  p32(&a, 0, fd);
  p64(&a, 8, (uintptr_t)&k);
  p64(&a, 16, (uintptr_t)&v);
  CHECK_OK(bpf(B_MAP_LOOKUP_ELEM, &a, ASZ));
  a.b[32] = 1;
  CHECK_ERRNO(bpf(B_MAP_LOOKUP_ELEM, &a, ASZ), EINVAL);
  memset(&a, 0, sizeof(a));
  p64(&a, 8, 0);
  a.b[20] = 1;
  CHECK_ERRNO(bpf(B_OBJ_GET, &a, ASZ), EINVAL);
  memset(&a, 0, sizeof(a));
  p32(&a, 0, T_ARRAY);
  p32(&a, 4, 4);
  p32(&a, 8, 4);
  p32(&a, 12, 2);
  a.b[120] = 1;
  CHECK_ERRNO(bpf(B_MAP_CREATE, &a, ASZ), EINVAL);

  // map_extra is only for bloom filters; a BTF key type needs a value type;
  // an offline NUMA node.
  memset(&a, 0, sizeof(a));
  p32(&a, 0, T_HASH);
  p32(&a, 4, 4);
  p32(&a, 8, 4);
  p32(&a, 12, 2);
  p64(&a, 64, 1);
  CHECK_ERRNO(bpf(B_MAP_CREATE, &a, ASZ), EINVAL);
  p64(&a, 64, 0);
  p32(&a, 52, 1);
  CHECK_ERRNO(bpf(B_MAP_CREATE, &a, ASZ), EINVAL);
  p32(&a, 52, 0);
  p32(&a, 16, 1 << 2);  // BPF_F_NUMA_NODE
  p32(&a, 24, 9999);
  CHECK_ERRNO(bpf(B_MAP_CREATE, &a, ASZ), EINVAL);
  close(fd);
}

static void test_ringbuf(void) {
  CHECK_ERRNO(map_create(T_RINGBUF, 4, 0, 4096, 0), EINVAL);
  CHECK_ERRNO(map_create(T_RINGBUF, 0, 4, 4096, 0), EINVAL);
  CHECK_ERRNO(map_create(T_RINGBUF, 0, 0, 0, 0), EINVAL);
  CHECK_ERRNO(map_create(T_RINGBUF, 0, 0, 100, 0), EINVAL);
  CHECK_ERRNO(map_create(T_RINGBUF, 0, 0, 6144, 0), EINVAL);  // page aligned, not a power of 2
  CHECK_ERRNO(map_create(T_RINGBUF, 0, 0, 4096, 1), EINVAL);
  int fd = map_create(T_RINGBUF, 0, 0, 8192, 0);
  CHECK(fd >= 0, "ringbuf create");
  if (fd < 0) return;
  char buf[8];
  CHECK_ERRNO(map_lookup(fd, NULL, buf), ENOTSUPP_);
  CHECK_ERRNO(map_update(fd, NULL, buf, 0), ENOTSUPP_);
  CHECK_ERRNO(map_delete(fd, NULL), ENOTSUPP_);
  CHECK_ERRNO(map_next(fd, NULL, buf), ENOTSUPP_);
  char key[4] = {0};
  CHECK_ERRNO(map_lookup(fd, key, buf), EINVAL);  // key_size 0 takes no key
  close(fd);
}

static void test_devmap_hash(void) {
  CHECK_ERRNO(map_create(T_DEVMAP_HASH, 8, 4, 4, 0), EINVAL);
  CHECK_ERRNO(map_create(T_DEVMAP_HASH, 4, 12, 4, 0), EINVAL);
  CHECK_ERRNO(map_create(T_DEVMAP_HASH, 4, 4, 0, 0), EINVAL);
  int fd = map_create(T_DEVMAP_HASH, 4, 4, 2, 0);
  CHECK(fd >= 0, "devmap_hash create");
  if (fd < 0) return;
  char info[88];
  memset(info, 0, sizeof(info));
  CHECK_OK(obj_info(fd, info, 88));
  uint32_t flags = g32(info, 20);
  CHECK(flags & F_RDONLY_PROG, "reported map_flags %#x lack BPF_F_RDONLY_PROG", flags);

  uint32_t lo = if_nametoindex("lo");
  CHECK(lo != 0, "no lo");
  uint32_t k = 5, v = lo, out = 0;
  CHECK_ERRNO(map_lookup(fd, &k, &out), ENOENT);
  CHECK_OK(map_update(fd, &k, &v, 0));
  CHECK_OK(map_lookup(fd, &k, &out));
  CHECK(out == lo, "ifindex %u", out);
  CHECK_ERRNO(map_update(fd, &k, &v, 1), EEXIST);
  CHECK_ERRNO(map_update(fd, &k, &v, 3), EINVAL);
  v = 0;
  CHECK_ERRNO(map_update(fd, &k, &v, 0), EINVAL);  // ifindex 0
  v = 0x7ffffff;
  errno = 0;
  long r = map_update(fd, &k, &v, 0);
  printf("devmap_hash update with an unknown ifindex: r=%ld errno=%d\n", r, errno);
  CHECK(r == -1 && (errno == ENODEV || errno == EINVAL), "unknown ifindex: r=%ld", r);
  k = 6;
  v = lo;
  CHECK_OK(map_update(fd, &k, &v, 0));
  k = 7;
  CHECK_ERRNO(map_update(fd, &k, &v, 0), E2BIG);
  k = 5;
  CHECK_OK(map_delete(fd, &k));
  CHECK_ERRNO(map_delete(fd, &k), ENOENT);
  close(fd);
}

int main(void) {
  test_attr_checks();
  test_ringbuf();
  test_devmap_hash();
  PARITY_DONE();
}
