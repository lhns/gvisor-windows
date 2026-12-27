// Death notifications (BC_REQUEST_DEATH_NOTIFICATION, BR_DEAD_BINDER,
// BC_DEAD_BINDER_DONE, BC_CLEAR_DEATH_NOTIFICATION) and the dead-node transaction
// outcomes (BR_DEAD_REPLY). Rules are those of the native driver.
#include "bhelp.h"

static uint32_t get_node(int fd) {
  struct br r;
  uint32_t out = txn_outcome(fd, 0, SRV_NODE, NULL, 0, NULL, 0, -1, &r);
  if (out != BR_REPLY) {
    printf("FAIL SRV_NODE outcome %#x\n", out);
    exit(1);
  }
  const struct flat_binder_object *o = (const void *)(uintptr_t)r.tr.data.ptr.buffer;
  uint32_t h = o->hdr.type == BINDER_TYPE_HANDLE ? o->handle : 0;
  CHECK(h != 0, "node reply is a handle (type %#x)", o->hdr.type);
  struct wb w = {.n = 0};
  wb_acquire(&w, h);
  wb_free(&w, r.tr.data.ptr.buffer);
  wb_send(fd, &w);
  return h;
}

static void death_cmd(int fd, uint32_t cmd, uint32_t handle, uint64_t cookie) {
  struct wb w = {.n = 0};
  wb_u32(&w, cmd);
  wb_u32(&w, handle);
  wb_u64(&w, cookie);
  CHECK_OK(wb_send(fd, &w));
}

static void dead_done(int fd, uint64_t cookie) {
  struct wb w = {.n = 0};
  wb_u32(&w, BC_DEAD_BINDER_DONE);
  wb_u64(&w, cookie);
  CHECK_OK(wb_send(fd, &w));
}

int main(void) {
  bsetup();
  pid_t srv = start_generic_server();
  void *map;
  int fd = bopen(&map);
  enter_looper(fd);

  uint32_t h1 = get_node(fd), h2 = get_node(fd), h3 = get_node(fd);
  CHECK(h1 != h2 && h2 != h3 && h1 != h3, "distinct handles %u %u %u", h1, h2, h3);

  // h1: notify; h2: requested, then cleared; h3: requested only after the death.
  death_cmd(fd, BC_REQUEST_DEATH_NOTIFICATION, h1, 0xd00d1);
  death_cmd(fd, BC_REQUEST_DEATH_NOTIFICATION, h2, 0xd00d2);
  death_cmd(fd, BC_CLEAR_DEATH_NOTIFICATION, h2, 0xd00d2);
  struct br b;
  CHECK(br_wait(fd, BR_CLEAR_DEATH_NOTIFICATION_DONE, &b) == 0, "clear done");
  CHECK(b.ptr == 0xd00d2, "clear done cookie %llx", (unsigned long long)b.ptr);

  // Requesting twice is an error the driver reports through the log only; the
  // request stays valid. Clearing with the wrong cookie is ignored.
  death_cmd(fd, BC_CLEAR_DEATH_NOTIFICATION, h1, 0xbad);

  CHECK_OK(kill(srv, SIGKILL));
  int st = 0;
  CHECK(waitpid(srv, &st, 0) == srv, "reap server");

  CHECK(br_wait(fd, BR_DEAD_BINDER, &b) == 0, "dead binder");
  CHECK(b.ptr == 0xd00d1, "dead binder cookie %llx", (unsigned long long)b.ptr);
  dead_done(fd, 0xd00d1);

  // Nothing else is pending: h2's request was cleared.
  struct pollfd pfd = {.fd = fd, .events = POLLIN};
  CHECK(poll(&pfd, 1, 300) == 0, "no further notification (revents %#x)", pfd.revents);

  // Death requested on an already dead node is delivered at once.
  death_cmd(fd, BC_REQUEST_DEATH_NOTIFICATION, h3, 0xd00d3);
  CHECK(br_wait(fd, BR_DEAD_BINDER, &b) == 0, "dead binder for a late request");
  CHECK(b.ptr == 0xd00d3, "late cookie %llx", (unsigned long long)b.ptr);
  dead_done(fd, 0xd00d3);

  // Transactions to dead nodes and to the dead context manager.
  struct br r;
  struct binder_extended_error ee;
  CHECK(txn_outcome(fd, h1, SRV_EMPTY, NULL, 0, NULL, 0, -1, &r) == BR_DEAD_REPLY, "transaction to a dead node");
  CHECK_OK(ext_error(fd, &ee));
  CHECK(ee.command == BR_DEAD_REPLY && ee.param == -EINVAL, "extended error command %u param %d", ee.command, ee.param);
  CHECK(txn_outcome(fd, 0, SRV_EMPTY, NULL, 0, NULL, 0, -1, &r) == BR_DEAD_REPLY, "transaction to the dead context manager");
  CHECK_OK(ext_error(fd, &ee));
  CHECK(ee.command == BR_DEAD_REPLY && ee.param == -EINVAL, "extended error command %u param %d", ee.command, ee.param);

  PARITY_DONE();
}
