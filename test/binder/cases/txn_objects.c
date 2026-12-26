// Transactions carrying every object kind (binder_transaction: translate_binder,
// translate_handle, translate_fd, fd arrays, PTR buffers with fixups), the
// reply path, sender identity, oneway, handle-to-handle translation and
// close-on-free of fd arrays. Rules are those of the native driver.
#include "bhelp.h"

#define NODE_PTR 0x1111
#define NODE_COOKIE 0x2222
#define NODE_FLAGS (0x7f | FLAT_BINDER_FLAG_ACCEPTS_FDS)

struct pbuf {
  uint64_t childptr;
  int32_t fds[2];
  uint64_t tail;
};

struct txn1 {
  struct flat_binder_object bobj;
  struct flat_binder_object fobj;
  struct binder_buffer_object p;
  struct binder_buffer_object c;
  struct binder_fd_array_object fda;
};

static pid_t client_pid;
static uint32_t h_x;  // the server's handle for the client's node

static void srv_check(int cond, const char *what) {
  if (!cond) {
    printf("FAIL (server) %s\n", what);
    parity_failed = 1;
  }
}

static int read_byte(int fd, char want, const char *what) {
  char c = 0;
  ssize_t n = read(fd, &c, 1);
  if (n != 1 || c != want) {
    printf("FAIL (server) %s: read fd %d: n=%zd c=%d (want %c) errno %s\n", what, fd, n, c, want, strerror(errno));
    parity_failed = 1;
    return -1;
  }
  return 0;
}

// The context manager: serves transaction 1 (objects), then relays a handle.
static void server(int ready_fd) {
  prctl(PR_SET_PDEATHSIG, SIGKILL);
  alarm(100);
  void *map;
  int fd = become_cm(&map);
  if (write(ready_fd, "r", 1) != 1) _exit(1);
  for (;;) {
    struct br b;
    if (br_wait(fd, BR_TRANSACTION, &b) < 0) _exit(1);
    const struct binder_transaction_data *tr = &b.tr;
    char *buf = (char *)(uintptr_t)tr->data.ptr.buffer;
    srv_check(buf >= (char *)map && buf + tr->data_size <= (char *)map + MAP_SIZE, "buffer inside the mapping");
    if (tr->code == 0x42) {
      srv_check(tr->sender_pid == client_pid, "sender_pid");
      srv_check(tr->sender_euid == 1234, "sender_euid");
      srv_check(tr->data_size == sizeof(struct txn1), "data_size");
      srv_check(tr->offsets_size == 5 * sizeof(binder_size_t), "offsets_size");
      const binder_size_t *offs = (const binder_size_t *)(uintptr_t)tr->data.ptr.offsets;
      srv_check((const char *)offs == buf + ALIGN8(tr->data_size), "offsets follow the data");
      const struct txn1 *d = (const struct txn1 *)buf;
      // BINDER -> HANDLE
      srv_check(d->bobj.hdr.type == BINDER_TYPE_HANDLE, "binder->handle type");
      srv_check(d->bobj.handle != 0, "binder->handle nonzero");
      srv_check(d->bobj.flags == NODE_FLAGS, "flags kept");
      h_x = d->bobj.handle;
      // FD
      srv_check(d->fobj.hdr.type == BINDER_TYPE_FD, "fd type");
      int f = d->fobj.handle;
      srv_check(f >= 3, "installed fd");
      srv_check((fcntl(f, F_GETFD) & FD_CLOEXEC) != 0, "installed fd is O_CLOEXEC");
      read_byte(f, 'A', "FD object");
      // PTR parent and child, scatter-gather area
      char *sg = buf + ALIGN8(tr->data_size) + ALIGN8(tr->offsets_size);
      srv_check(d->p.hdr.type == BINDER_TYPE_PTR, "ptr type");
      srv_check(d->p.buffer == (uintptr_t)sg, "parent buffer at the start of the sg area");
      srv_check(d->p.length == sizeof(struct pbuf), "parent length");
      srv_check(d->c.buffer == (uintptr_t)sg + ALIGN8(sizeof(struct pbuf)), "child buffer after the parent");
      srv_check(strcmp((const char *)(uintptr_t)d->c.buffer, "child!") == 0, "child contents");
      const struct pbuf *pb = (const struct pbuf *)sg;
      srv_check(pb->childptr == d->c.buffer, "child pointer fixed up in the parent");
      srv_check(pb->tail == 0x5555, "parent tail copied");
      // FDA
      srv_check(d->fda.hdr.type == BINDER_TYPE_FDA, "fda type");
      srv_check(d->fda.num_fds == 2, "fda num_fds");
      srv_check(pb->fds[0] >= 3 && pb->fds[1] >= 3 && pb->fds[0] != pb->fds[1], "fda fds installed");
      srv_check((fcntl(pb->fds[0], F_GETFD) & FD_CLOEXEC) != 0, "fda fd is O_CLOEXEC");
      read_byte(pb->fds[0], 'B', "FDA[0]");
      read_byte(pb->fds[1], 'C', "FDA[1]");
      int fda0 = pb->fds[0], fda1 = pb->fds[1];
      uint32_t hx = d->bobj.handle;

      struct wb w = {.n = 0};
      wb_acquire(&w, hx);
      wb_free(&w, tr->data.ptr.buffer);
      wb_send(fd, &w);
      // The fd array is closed with the buffer, the plain fd stays.
      errno = 0;
      srv_check(fcntl(fda0, F_GETFD) == -1 && errno == EBADF, "fda fd 0 closed by BC_FREE_BUFFER");
      errno = 0;
      srv_check(fcntl(fda1, F_GETFD) == -1 && errno == EBADF, "fda fd 1 closed by BC_FREE_BUFFER");
      srv_check(fcntl(f, F_GETFD) != -1, "plain fd stays open after BC_FREE_BUFFER");

      // Reply: the handle goes back (the client sees its own BINDER) and data.
      struct {
        struct flat_binder_object o;
        char s[8];
      } r;
      memset(&r, 0, sizeof(r));
      r.o.hdr.type = BINDER_TYPE_HANDLE;
      r.o.handle = hx;
      r.o.flags = NODE_FLAGS;
      memcpy(r.s, "reply!", 7);
      binder_size_t off = 0;
      wb_txn(&w, 1, 0, 0, 0, &r, sizeof(r), &off, sizeof(off), -1);
      wb_send(fd, &w);
    } else if (tr->code == 0x43) {
      // Another process asks for the client's node: handle -> handle.
      struct flat_binder_object o;
      memset(&o, 0, sizeof(o));
      o.hdr.type = BINDER_TYPE_HANDLE;
      o.handle = h_x;
      o.flags = NODE_FLAGS;
      binder_size_t off = 0;
      srv_reply(fd, &b, &o, sizeof(o), &off, sizeof(off));
    } else {
      srv_reply(fd, &b, NULL, 0, NULL, 0);
    }
    if (parity_failed) _exit(1);
  }
}

// Third process: asks the context manager for the client's node and calls it.
static void other(int go_fd, int ready_fd) {
  prctl(PR_SET_PDEATHSIG, SIGKILL);
  alarm(100);
  void *map;
  int fd = bopen(&map);
  if (write(ready_fd, "r", 1) != 1) _exit(1);
  char c;
  if (read(go_fd, &c, 1) != 1) _exit(1);
  struct br b;
  uint32_t out = txn_outcome(fd, 0, 0x43, NULL, 0, NULL, 0, -1, &b);
  CHECK(out == BR_REPLY, "other: ask for the node: %#x", out);
  struct flat_binder_object *o = (struct flat_binder_object *)(uintptr_t)b.tr.data.ptr.buffer;
  CHECK(o->hdr.type == BINDER_TYPE_HANDLE, "other: handle->handle type %#x", o->hdr.type);
  CHECK(o->handle != 0, "other: handle nonzero");
  uint32_t h = o->handle;
  struct wb w = {.n = 0};
  wb_acquire(&w, h);
  wb_free(&w, b.tr.data.ptr.buffer);
  wb_send(fd, &w);

  char ping[] = "ping";
  out = txn_outcome(fd, h, 0x44, ping, sizeof(ping), NULL, 0, -1, &b);
  CHECK(out == BR_REPLY, "other: ping: %#x", out);
  CHECK(out == BR_REPLY && b.tr.data_size == 5 && memcmp((void *)(uintptr_t)b.tr.data.ptr.buffer, "pong", 5) == 0, "other: pong");
  wb_free(&w, b.tr.data.ptr.buffer);
  wb_send(fd, &w);

  // oneway: only BR_TRANSACTION_COMPLETE comes back
  wb_txn(&w, 0, h, 0x45, TF_ONE_WAY, ping, sizeof(ping), NULL, 0, -1);
  CHECK_OK(wb_send(fd, &w));
  CHECK(br_wait(fd, BR_TRANSACTION_COMPLETE, &b) == 0, "other: oneway complete");
  _exit(parity_failed ? 1 : 0);
}

int main(void) {
  bsetup();
  int pa[2], pb[2], pc[2];
  CHECK_OK(pipe(pa));
  CHECK_OK(pipe(pb));
  CHECK_OK(pipe(pc));
  CHECK_OK(write(pa[1], "A", 1));
  CHECK_OK(write(pb[1], "B", 1));
  CHECK_OK(write(pc[1], "C", 1));

  client_pid = getpid();
  int ready[2], go[2], oready[2];
  CHECK_OK(pipe(ready));
  CHECK_OK(pipe(go));
  CHECK_OK(pipe(oready));
  pid_t srv = fork();
  if (srv == 0) {
    close(ready[0]);
    server(ready[1]);
  }
  char c;
  CHECK(read(ready[0], &c, 1) == 1, "server ready");
  pid_t oth = fork();
  if (oth == 0) {
    close(oready[0]);
    other(go[0], oready[1]);
  }
  CHECK(read(oready[0], &c, 1) == 1, "other ready");

  void *map;
  int fd = bopen(&map);
  CHECK_OK(setresuid(1234, 1234, 1234));  // after the open: the node is 0600 root

  struct txn1 d;
  memset(&d, 0, sizeof(d));
  struct pbuf pbuf;
  memset(&pbuf, 0, sizeof(pbuf));
  pbuf.childptr = 0xdeadbeef;
  pbuf.fds[0] = pb[0];
  pbuf.fds[1] = pc[0];
  pbuf.tail = 0x5555;
  char cbuf[8] = "child!";
  d.bobj.hdr.type = BINDER_TYPE_BINDER;
  d.bobj.flags = NODE_FLAGS;
  d.bobj.binder = NODE_PTR;
  d.bobj.cookie = NODE_COOKIE;
  d.fobj.hdr.type = BINDER_TYPE_FD;
  d.fobj.handle = pa[0];
  d.p.hdr.type = BINDER_TYPE_PTR;
  d.p.buffer = (uintptr_t)&pbuf;
  d.p.length = sizeof(pbuf);
  d.c.hdr.type = BINDER_TYPE_PTR;
  d.c.buffer = (uintptr_t)cbuf;
  d.c.length = sizeof(cbuf);
  d.c.flags = BINDER_BUFFER_FLAG_HAS_PARENT;
  d.c.parent = 2;
  d.c.parent_offset = 0;
  d.fda.hdr.type = BINDER_TYPE_FDA;
  d.fda.num_fds = 2;
  d.fda.parent = 2;
  d.fda.parent_offset = offsetof(struct pbuf, fds);
  binder_size_t offs[5] = {offsetof(struct txn1, bobj), offsetof(struct txn1, fobj), offsetof(struct txn1, p),
                           offsetof(struct txn1, c), offsetof(struct txn1, fda)};

  struct br r;
  uint32_t out = txn_outcome(fd, 0, 0x42, &d, sizeof(d), offs, sizeof(offs), ALIGN8(sizeof(pbuf)) + ALIGN8(sizeof(cbuf)), &r);
  CHECK(out == BR_REPLY, "transaction with all objects: outcome %#x", out);
  if (out == BR_REPLY) {
    CHECK(r.tr.data_size == 24 + 8, "reply data_size %llu", (unsigned long long)r.tr.data_size);
    CHECK(r.tr.offsets_size == 8, "reply offsets_size");
    CHECK(r.tr.sender_pid == 0 || r.tr.sender_pid == srv, "reply sender_pid %d", r.tr.sender_pid);
    const struct flat_binder_object *o = (const void *)(uintptr_t)r.tr.data.ptr.buffer;
    CHECK(o->hdr.type == BINDER_TYPE_BINDER, "handle->binder type %#x", o->hdr.type);
    CHECK(o->binder == NODE_PTR && o->cookie == NODE_COOKIE, "binder ptr/cookie %llx/%llx", (unsigned long long)o->binder, (unsigned long long)o->cookie);
    CHECK(o->flags == NODE_FLAGS, "flags %#x", o->flags);
    CHECK(memcmp((const char *)o + 24, "reply!", 7) == 0, "reply data");
    struct wb w = {.n = 0};
    wb_free(&w, r.tr.data.ptr.buffer);
    wb_send(fd, &w);
  }

  // The server holds a reference to our node now: we were told so.
  // Serve the third process: it calls our node (handle -> handle).
  enter_looper(fd);
  CHECK_OK(write(go[1], "g", 1));
  struct br b;
  CHECK(br_wait(fd, BR_TRANSACTION, &b) == 0, "ping arrives");
  CHECK(b.tr.target.ptr == NODE_PTR && b.tr.cookie == NODE_COOKIE, "target ptr/cookie %llx/%llx", (unsigned long long)b.tr.target.ptr, (unsigned long long)b.tr.cookie);
  CHECK(b.tr.code == 0x44, "code %#x", b.tr.code);
  CHECK(b.tr.sender_pid == oth, "sender_pid %d want %d", b.tr.sender_pid, oth);
  CHECK(b.tr.sender_euid == 0, "sender_euid %u", b.tr.sender_euid);
  CHECK(b.tr.data_size == 5 && memcmp((void *)(uintptr_t)b.tr.data.ptr.buffer, "ping", 5) == 0, "ping data");
  {
    struct wb w = {.n = 0};
    wb_free(&w, b.tr.data.ptr.buffer);
    wb_txn(&w, 1, 0, 0, 0, "pong", 5, NULL, 0, -1);
    CHECK_OK(wb_send(fd, &w));
  }
  CHECK(br_wait(fd, BR_TRANSACTION, &b) == 0, "oneway arrives");
  CHECK(b.tr.code == 0x45 && (b.tr.flags & TF_ONE_WAY), "oneway code %#x flags %#x", b.tr.code, b.tr.flags);
  {
    struct wb w = {.n = 0};
    wb_free(&w, b.tr.data.ptr.buffer);
    CHECK_OK(wb_send(fd, &w));
  }

  int st = 0;
  CHECK(waitpid(oth, &st, 0) == oth && WIFEXITED(st) && WEXITSTATUS(st) == 0, "other process status %#x", st);
  kill(srv, SIGKILL);
  PARITY_DONE();
}
