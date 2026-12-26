#define _GNU_SOURCE
// eBPF ARRAY and PERCPU_ARRAY through bpf(2): fixed 4-byte keys, preallocated
// zero elements, E2BIG/ENOENT/EINVAL for out-of-range and delete, iteration.
// parity-runsc-flags: --ebpf
#include "ebpf.h"

int main(void) {
  CHECK_ERRNO(map_create(T_ARRAY, 8, 8, 4, 0), EINVAL);
  CHECK_ERRNO(map_create(T_ARRAY, 4, 8, 0, 0), EINVAL);
  CHECK_ERRNO(map_create(T_ARRAY, 4, 0, 4, 0), EINVAL);
  CHECK_ERRNO(map_create(T_ARRAY, 4, 8, 4, 1), EINVAL);  // BPF_F_NO_PREALLOC

  int fd = map_create_full(T_ARRAY, 4, 8, 3, 0, "arr");
  CHECK(fd >= 0, "array create");
  if (fd >= 0) {
    uint64_t v = 0xabcd, out = 99;
    uint32_t k;
    for (k = 0; k < 3; k++) {
      out = 99;
      CHECK_OK(map_lookup(fd, &k, &out));
      CHECK(out == 0, "initial value of %u: %llx", k, (unsigned long long)out);
    }
    k = 3;
    CHECK_ERRNO(map_lookup(fd, &k, &out), ENOENT);
    CHECK_ERRNO(map_update(fd, &k, &v, 0), E2BIG);
    k = 2;
    CHECK_OK(map_update(fd, &k, &v, 0));
    CHECK_OK(map_update(fd, &k, &v, 2));
    CHECK_ERRNO(map_update(fd, &k, &v, 1), EEXIST);  // BPF_NOEXIST: every element exists
    CHECK_ERRNO(map_update(fd, &k, &v, 3), EINVAL);
    CHECK_OK(map_lookup(fd, &k, &out));
    CHECK(out == 0xabcd, "updated value");
    CHECK_ERRNO(map_delete(fd, &k), EINVAL);

    uint32_t next = 77;
    CHECK_OK(map_next(fd, NULL, &next));
    CHECK(next == 0, "first key %u", next);
    k = 0;
    CHECK_OK(map_next(fd, &k, &next));
    CHECK(next == 1, "next after 0: %u", next);
    k = 2;
    CHECK_ERRNO(map_next(fd, &k, &next), ENOENT);
    k = 50;
    CHECK_OK(map_next(fd, &k, &next));  // an out-of-range key starts over
    CHECK(next == 0, "next after out-of-range: %u", next);
    close(fd);
  }

  int ncpu = possible_cpus();
  CHECK(ncpu >= 1, "possible cpus %d", ncpu);
  if (ncpu < 1) PARITY_DONE();
  fd = map_create(T_PERCPU_ARRAY, 4, 12, 2, 0);
  CHECK(fd >= 0, "percpu array create");
  if (fd >= 0) {
    uint32_t vs = round8(12) * ncpu;
    unsigned char* in = calloc(1, vs);
    unsigned char* out = malloc(vs);
    for (int c = 0; c < ncpu; c++) in[c * 16] = 10 + c;
    uint32_t k = 1;
    CHECK_OK(map_update(fd, &k, in, 0));
    memset(out, 0xee, vs);
    CHECK_OK(map_lookup(fd, &k, out));
    for (int c = 0; c < ncpu; c++) CHECK(out[c * 16] == 10 + c, "cpu %d value %u", c, out[c * 16]);
    k = 0;
    memset(out, 0xee, vs);
    CHECK_OK(map_lookup(fd, &k, out));
    for (uint32_t i = 0; i < vs; i++) CHECK(out[i] == 0, "element 0 byte %u is %u", i, out[i]);
    close(fd);
  }
  PARITY_DONE();
}
