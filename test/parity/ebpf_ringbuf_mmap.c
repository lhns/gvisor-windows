#define _GNU_SOURCE
// RINGBUF map fd mmap layout and permissions (kernel/bpf/ringbuf.c): page 0
// is the consumer page (read-write only as a one-page MAP_SHARED mapping at
// offset 0), page 1 the producer page and the data pages (twice, back to
// back) are read-only whatever mprotect asks; MAP_PRIVATE and out-of-range
// mappings fail; poll gives no event without a record.
// parity-runsc-flags: --ebpf
#include <fcntl.h>
#include <poll.h>
#include <sys/uio.h>
#include <sys/epoll.h>

#include "ebpf.h"

#define PG 4096UL
#define DATA (2 * PG)  // data area of the map under test

static void expect_map_fail(void* p, int err, const char* what) {
  CHECK(p == MAP_FAILED && errno == err, "%s: p=%p errno=%d", what, p, errno);
}

int main(void) {
  int rb = map_create(T_RINGBUF, 0, 0, DATA, 0);
  CHECK(rb >= 0, "ringbuf create");
  if (rb < 0) PARITY_DONE();

  // The consumer page is writable.
  volatile uint64_t* cons = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_SHARED, rb, 0);
  CHECK(cons != MAP_FAILED, "consumer page rw");
  if (cons != MAP_FAILED) {
    CHECK(*cons == 0, "consumer_pos %llu", (unsigned long long)*cons);
    *cons = 0;
    // read-only and back: VM_MAYWRITE was kept.
    CHECK_OK(mprotect((void*)cons, PG, PROT_READ));
    CHECK_OK(mprotect((void*)cons, PG, PROT_READ | PROT_WRITE));
  }
  // The producer page is read-only; mprotect cannot change that.
  volatile uint64_t* prod = mmap(NULL, PG, PROT_READ, MAP_SHARED, rb, PG);
  CHECK(prod != MAP_FAILED, "producer page ro");
  if (prod != MAP_FAILED) {
    CHECK(*prod == 0, "producer_pos %llu", (unsigned long long)*prod);
    CHECK_ERRNO(mprotect((void*)prod, PG, PROT_READ | PROT_WRITE), EACCES);
    // Nor can /proc/self/mem (FOLL_FORCE) or process_vm_writev write it.
    uint64_t v = 0x4141;
    int mem = open("/proc/self/mem", O_RDWR);
    CHECK(mem >= 0, "open /proc/self/mem");
    if (mem >= 0) {
      CHECK(pwrite(mem, &v, sizeof(v), (off_t)(uintptr_t)prod) == -1, "/proc/self/mem write to producer page");
      close(mem);
    }
    struct iovec l = {.iov_base = &v, .iov_len = sizeof(v)};
    struct iovec r = {.iov_base = (void*)prod, .iov_len = sizeof(v)};
    CHECK(process_vm_writev(getpid(), &l, 1, &r, 1, 0) == -1, "process_vm_writev to producer page");
    CHECK(*prod == 0, "producer_pos after forced writes %llu", (unsigned long long)*prod);
  }
  // A read-only mapping of the consumer page cannot be made writable either.
  void* ro_cons = mmap(NULL, PG, PROT_READ, MAP_SHARED, rb, 0);
  CHECK(ro_cons != MAP_FAILED, "consumer page ro");
  if (ro_cons != MAP_FAILED) CHECK_ERRNO(mprotect(ro_cons, PG, PROT_READ | PROT_WRITE), EACCES);

  // Writable mappings of anything else, or of more than the consumer page.
  expect_map_fail(mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_SHARED, rb, PG), EPERM, "producer rw");
  expect_map_fail(mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_SHARED, rb, 2 * PG), EPERM, "data rw");
  expect_map_fail(mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, rb, 0), EPERM, "consumer+producer rw");
  expect_map_fail(mmap(NULL, PG, PROT_READ, MAP_PRIVATE, rb, 0), EINVAL, "private");

  // Two metadata pages plus the data area twice: six pages.
  void* all = mmap(NULL, 6 * PG, PROT_READ, MAP_SHARED, rb, 0);
  CHECK(all != MAP_FAILED, "whole layout ro");
  if (all != MAP_FAILED) {
    unsigned char* d = (unsigned char*)all + 2 * PG;
    CHECK(memcmp(d, d + DATA, DATA) == 0, "data area is mapped twice");
  }
  void* data2 = mmap(NULL, 2 * DATA, PROT_READ, MAP_SHARED, rb, 2 * PG);
  CHECK(data2 != MAP_FAILED, "data area twice at offset 2 pages");
  expect_map_fail(mmap(NULL, 7 * PG, PROT_READ, MAP_SHARED, rb, 0), EINVAL, "one page past the layout");
  expect_map_fail(mmap(NULL, PG, PROT_READ, MAP_SHARED, rb, 6 * PG), EINVAL, "offset past the layout");

  // Poll: no committed record, no event.
  struct pollfd pf = {.fd = rb, .events = POLLIN};
  CHECK(poll(&pf, 1, 0) == 0, "poll revents %#x", pf.revents);
  int ep = epoll_create1(0);
  struct epoll_event ev = {.events = EPOLLIN};
  CHECK_OK(epoll_ctl(ep, EPOLL_CTL_ADD, rb, &ev));
  struct epoll_event out;
  CHECK(epoll_wait(ep, &out, 1, 0) == 0, "epoll_wait");
  close(ep);

  // Other map types: mmap is not supported (ENOTSUPP), poll reports EPOLLERR.
  int h = map_create(T_HASH, 4, 4, 2, 0);
  CHECK(h >= 0, "hash create");
  if (h >= 0) {
    expect_map_fail(mmap(NULL, PG, PROT_READ, MAP_SHARED, h, 0), ENOTSUPP_, "hash mmap");
    pf = (struct pollfd){.fd = h, .events = POLLIN};
    CHECK(poll(&pf, 1, 0) == 1 && (pf.revents & POLLERR), "hash poll revents %#x", pf.revents);
    close(h);
  }

  // Access from OBJ_GET file_flags carries over to mmap.
  CHECK_OK(mount_bpffs("/tmp/brb"));
  CHECK_OK(obj_pin(rb, "/tmp/brb/rb"));
  int gro = (int)obj_get("/tmp/brb/rb", F_RDONLY);
  int gwo = (int)obj_get("/tmp/brb/rb", F_WRONLY);
  CHECK(gro >= 0 && gwo >= 0, "obj_get %d %d", gro, gwo);
  if (gro >= 0) {
    expect_map_fail(mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_SHARED, gro, 0), EACCES, "rdonly fd, writable consumer");
    // A read-only fd gives VM_SHARED up in do_mmap: the map refuses it.
    void* p = mmap(NULL, PG, PROT_READ, MAP_SHARED, gro, PG);
    expect_map_fail(p, EINVAL, "rdonly fd, shared read-only mapping");
  }
  if (gwo >= 0) expect_map_fail(mmap(NULL, PG, PROT_READ, MAP_SHARED, gwo, 0), EACCES, "wronly fd");
  PARITY_DONE();
}
