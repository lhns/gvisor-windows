// Error returns: BR_FAILED_REPLY / BR_DEAD_REPLY and BINDER_GET_EXTENDED_ERROR,
// object and offset validation, ACCEPTS_FDS, buffer space, BINDER_FREEZE and
// unknown ioctls, EINTR with write_consumed written back. Rules are those of the
// native driver.
#include "bhelp.h"

static void expect_failed(int fd, const char *what, uint32_t target, const void *data, size_t dsz,
                          const binder_size_t *offs, size_t osz, uint32_t want_cmd, int32_t want_param) {
  struct br r;
  struct binder_extended_error ee;
  uint32_t out = txn_outcome(fd, target, SRV_EMPTY, data, dsz, offs, osz, -1, &r);
  CHECK(out == want_cmd, "%s: outcome %#x want %#x", what, out, want_cmd);
  CHECK_OK(ext_error(fd, &ee));
  CHECK(ee.id != 0, "%s: extended error id", what);
  CHECK(ee.command == want_cmd, "%s: extended error command %#x", what, ee.command);
  CHECK(ee.param == want_param, "%s: extended error param %d want %d", what, ee.param, want_param);
  // Reading it resets it.
  CHECK_OK(ext_error(fd, &ee));
  CHECK(ee.id == 0 && ee.command == BR_OK && ee.param == 0, "%s: extended error not reset (%u %u %d)", what, ee.id, ee.command, ee.param);
}

static void on_alarm(int sig) { (void)sig; }

int main(void) {
  bsetup();
  pid_t srv = start_generic_server();
  void *map;
  int fd = bopen(&map);
  enter_looper(fd);
  struct binder_extended_error ee;

  CHECK_OK(ext_error(fd, &ee));
  CHECK(ee.id == 0 && ee.command == BR_OK && ee.param == 0, "initial extended error (%u %u %d)", ee.id, ee.command, ee.param);

  // Invalid handle.
  expect_failed(fd, "invalid handle", 77, NULL, 0, NULL, 0, BR_FAILED_REPLY, -EINVAL);

  // Offsets: size not a multiple of 8, out of range, unaligned, bad object type.
  struct flat_binder_object o;
  memset(&o, 0, sizeof(o));
  binder_size_t off0 = 0, off_far = 1000, off_unaligned = 4;
  expect_failed(fd, "offsets_size not a multiple of 8", 0, &o, sizeof(o), &off0, 4, BR_FAILED_REPLY, -EINVAL);
  expect_failed(fd, "offset out of range", 0, &o, sizeof(o), &off_far, 8, BR_FAILED_REPLY, -EFAULT);
  expect_failed(fd, "unaligned offset", 0, &o, sizeof(o), &off_unaligned, 8, BR_FAILED_REPLY, -EINVAL);
  o.hdr.type = 0x12345678;
  expect_failed(fd, "bad object type", 0, &o, sizeof(o), &off0, 8, BR_FAILED_REPLY, -EINVAL);

  // A transaction larger than the receiver's buffer.
  static char big[200000];
  expect_failed(fd, "larger than the receive buffer", 0, big, sizeof(big), NULL, 0, BR_FAILED_REPLY, -ENOSPC);

  // An fd to a node that does not accept fds (the server's SRV_NODE nodes do not).
  struct br r;
  CHECK(txn_outcome(fd, 0, SRV_NODE, NULL, 0, NULL, 0, -1, &r) == BR_REPLY, "get a node");
  const struct flat_binder_object *no = (const void *)(uintptr_t)r.tr.data.ptr.buffer;
  uint32_t h = no->hdr.type == BINDER_TYPE_HANDLE ? no->handle : 0;
  CHECK(h != 0, "node handle");
  struct wb w = {.n = 0};
  wb_acquire(&w, h);
  wb_free(&w, r.tr.data.ptr.buffer);
  wb_send(fd, &w);
  struct flat_binder_object fo;
  memset(&fo, 0, sizeof(fo));
  fo.hdr.type = BINDER_TYPE_FD;
  fo.handle = 0;  // stdin: valid, the node refuses it before that matters
  expect_failed(fd, "fd to a node without ACCEPTS_FDS", h, &fo, sizeof(fo), &off0, 8, BR_FAILED_REPLY, -EPERM);
  // The context manager accepts fds, but an invalid fd is EBADF.
  fo.handle = 999;
  expect_failed(fd, "invalid fd", 0, &fo, sizeof(fo), &off0, 8, BR_FAILED_REPLY, -EBADF);

  // The driver still works after errors.
  CHECK(txn_outcome(fd, 0, SRV_EMPTY, NULL, 0, NULL, 0, -1, &r) == BR_REPLY, "transaction after errors");
  wb_free(&w, r.tr.data.ptr.buffer);
  wb_send(fd, &w);

  // Freeze is not supported (here: a pid that has no binder open), unknown ioctls.
  struct binder_freeze_info fi = {.pid = 1, .enable = 1, .timeout_ms = 0};
  CHECK_ERRNO(ioctl(fd, BINDER_FREEZE, &fi), EINVAL);
  CHECK_ERRNO(ioctl(fd, _IO('b', 99), 0), EINVAL);

  // A blocking read interrupted by a signal: EINTR, write_consumed written back.
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = on_alarm;  // no SA_RESTART
  CHECK_OK(sigaction(SIGALRM, &sa, NULL));
  struct wb ww = {.n = 0};
  wb_u32(&ww, BC_INCREFS);
  wb_u32(&ww, 0);  // handle 0 is the context manager's node, which we reference
  unsigned char rbuf[256];
  struct binder_write_read bw;
  memset(&bw, 0, sizeof(bw));
  bw.write_size = ww.n;
  bw.write_buffer = (uintptr_t)ww.b;
  bw.read_size = sizeof(rbuf);
  bw.read_buffer = (uintptr_t)rbuf;
  alarm(1);
  errno = 0;
  int rc = ioctl(fd, BINDER_WRITE_READ, &bw);
  int e = errno;
  alarm(100);
  CHECK(rc == -1 && e == EINTR, "blocking read interrupted: rc %d errno %d", rc, e);
  CHECK(bw.write_consumed == ww.n, "write_consumed %llu want %zu", (unsigned long long)bw.write_consumed, ww.n);

  kill(srv, SIGKILL);
  PARITY_DONE();
}
