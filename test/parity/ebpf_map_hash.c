#define _GNU_SOURCE
// eBPF HASH and PERCPU_HASH through bpf(2): update flags, limits, iteration
// and the per-CPU value layout (ncpu * round_up(value_size, 8) bytes, ncpu
// from /sys/devices/system/cpu/possible).
// parity-runsc-flags: --ebpf
#include "ebpf.h"

static int count_keys(int fd, uint32_t ks) {
  uint32_t seen[16];
  uint32_t key[4], next[4];
  int n = 0;
  long r = map_next(fd, NULL, next);
  while (r == 0 && n < 16) {
    seen[n++] = next[0];
    memcpy(key, next, ks);
    r = map_next(fd, key, next);
  }
  CHECK(r == -1 && errno == ENOENT, "next after last: r=%ld", r);
  for (int i = 0; i < n; i++)
    for (int j = i + 1; j < n; j++) CHECK(seen[i] != seen[j], "duplicate key %u", seen[i]);
  return n;
}

static void test_hash(void) {
  int fd = map_create_full(T_HASH, 4, 8, 4, 0, "h.1_ok");
  CHECK(fd >= 0, "hash create");
  if (fd < 0) return;
  uint32_t k = 1;
  uint64_t v = 0x1122334455667788ull, out = 0;
  CHECK_ERRNO(map_lookup(fd, &k, &out), ENOENT);
  CHECK_ERRNO(map_update(fd, &k, &v, 1 /*NOEXIST*/ + 1 /*=EXIST*/), ENOENT);  // EXIST on a missing key
  CHECK_OK(map_update(fd, &k, &v, 1));
  CHECK_ERRNO(map_update(fd, &k, &v, 1), EEXIST);
  v = 7;
  CHECK_OK(map_update(fd, &k, &v, 2));
  CHECK_OK(map_lookup(fd, &k, &out));
  CHECK(out == 7, "lookup value %llx", (unsigned long long)out);
  CHECK_ERRNO(map_update(fd, &k, &v, 3), EINVAL);
  CHECK_ERRNO(map_update(fd, &k, &v, 4), EINVAL);  // BPF_F_LOCK without a lock in the value
  CHECK_ERRNO(elem_op(B_MAP_LOOKUP_ELEM, fd, &k, &out, 2), EINVAL);
  for (k = 2; k <= 4; k++) CHECK_OK(map_update(fd, &k, &v, 0));
  k = 5;
  CHECK_ERRNO(map_update(fd, &k, &v, 0), E2BIG);  // full
  k = 3;
  CHECK_OK(map_update(fd, &k, &v, 0));  // overwriting a present key still works
  CHECK(count_keys(fd, 4) == 4, "key count");
  CHECK_OK(map_delete(fd, &k));
  CHECK_ERRNO(map_delete(fd, &k), ENOENT);
  k = 5;
  CHECK_OK(map_update(fd, &k, &v, 0));
  CHECK(count_keys(fd, 4) == 4, "key count after replace");
  close(fd);
}

static void test_percpu_hash(void) {
  int ncpu = possible_cpus();
  CHECK(ncpu >= 1, "possible cpus %d", ncpu);
  if (ncpu < 1) return;
  int fd = map_create(T_PERCPU_HASH, 4, 4, 8, 0);
  CHECK(fd >= 0, "percpu hash create");
  if (fd < 0) return;
  uint32_t vs = round8(4) * ncpu;
  uint32_t* in = calloc(1, vs);
  uint32_t* out = calloc(1, vs);
  for (int c = 0; c < ncpu; c++) in[c * 2] = 100 + c;
  uint32_t k = 9;
  CHECK_OK(map_update(fd, &k, in, 0));
  memset(out, 0xff, vs);
  CHECK_OK(map_lookup(fd, &k, out));
  for (int c = 0; c < ncpu; c++) CHECK(out[c * 2] == (uint32_t)(100 + c), "cpu %d value %u", c, out[c * 2]);
  CHECK(count_keys(fd, 4) == 1, "percpu key count");
  close(fd);
}

static void test_create_errors(void) {
  int fd;
  CHECK_ERRNO(map_create(T_HASH, 0, 8, 4, 0), EINVAL);
  CHECK_ERRNO(map_create(T_HASH, 4, 0, 4, 0), EINVAL);
  CHECK_ERRNO(map_create(T_HASH, 4, 8, 0, 0), EINVAL);
  CHECK_ERRNO(map_create(T_HASH, 4, 8, 4, 1u << 30), EINVAL);
  CHECK_ERRNO(map_create(T_HASH, 0x400000, 8, 4, 0), E2BIG);
  CHECK_ERRNO(map_create_full(T_HASH, 4, 8, 4, 0, "bad name"), EINVAL);
  CHECK_ERRNO(map_create_full(T_HASH, 4, 8, 4, 0, "0123456789abcdef"), EINVAL);  // no NUL in 16 bytes
  fd = map_create_full(T_HASH, 4, 8, 4, 0, "0123456789abcde");
  CHECK(fd >= 0, "15-char name");
  if (fd >= 0) close(fd);
}

int main(void) {
  test_hash();
  test_percpu_hash();
  test_create_errors();
  PARITY_DONE();
}
