// Helpers for the binder cases (test/binder/cases): own binderfs, open+mmap,
// command writer, a tiny BR parser, a context-manager server. Static C against
// the uapi header only; a case that includes this must define nothing it needs
// twice.
#ifndef BHELP_H
#define BHELP_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <linux/android/binder.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

#define MAP_SIZE (128 * 1024)
#define ALIGN8(x) (((x) + 7) & ~(size_t)7)

static char devpath[256];

// Mounts a fresh binderfs (one new context) in a private mount namespace.
static void bsetup(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  alarm(120);  // a hung driver must fail the case, not the job
  if (unshare(CLONE_NEWNS) < 0) SKIP("unshare(CLONE_NEWNS): %s", strerror(errno));
  CHECK_OK(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));
  static char dir[] = "/tmp/bfsXXXXXX";
  if (!mkdtemp(dir)) SKIP("mkdtemp: %s", strerror(errno));
  if (mount("binder", dir, "binder", 0, NULL) < 0) {
    printf("FAIL mount binderfs: %s\n", strerror(errno));
    exit(1);
  }
  snprintf(devpath, sizeof(devpath), "%s/binder", dir);
}

// Opens the device and maps the receive buffer. A child must die with its parent.
static int bopen(void **map) {
  int fd = open(devpath, O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    printf("FAIL open %s: %s\n", devpath, strerror(errno));
    exit(1);
  }
  void *m = mmap(NULL, MAP_SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
  if (m == MAP_FAILED) {
    printf("FAIL mmap: %s\n", strerror(errno));
    exit(1);
  }
  if (map) *map = m;
  return fd;
}

static int bwr(int fd, const void *w, size_t wn, void *r, size_t rn, size_t *wc, size_t *rc) {
  struct binder_write_read b;
  memset(&b, 0, sizeof(b));
  b.write_size = wn;
  b.write_buffer = (uintptr_t)w;
  b.read_size = rn;
  b.read_buffer = (uintptr_t)r;
  int ret = ioctl(fd, BINDER_WRITE_READ, &b);
  if (wc) *wc = b.write_consumed;
  if (rc) *rc = b.read_consumed;
  return ret;
}

// A command buffer under construction.
struct wb {
  unsigned char b[4096];
  size_t n;
};
static void wb_put(struct wb *w, const void *p, size_t n) {
  memcpy(w->b + w->n, p, n);
  w->n += n;
}
static void wb_u32(struct wb *w, uint32_t v) { wb_put(w, &v, 4); }
static void wb_u64(struct wb *w, uint64_t v) { wb_put(w, &v, 8); }

// Appends BC_TRANSACTION[_SG] / BC_REPLY[_SG] (sg: buffers_size >= 0 adds the SG field).
static void wb_txn(struct wb *w, int reply, uint32_t target, uint32_t code, uint32_t flags,
                   const void *data, size_t dsz, const binder_size_t *offs, size_t osz,
                   long sg) {
  struct binder_transaction_data tr;
  memset(&tr, 0, sizeof(tr));
  tr.target.handle = target;
  tr.code = code;
  tr.flags = flags;
  tr.data_size = dsz;
  tr.offsets_size = osz;
  tr.data.ptr.buffer = (uintptr_t)data;
  tr.data.ptr.offsets = (uintptr_t)offs;
  uint32_t cmd = reply ? (sg >= 0 ? BC_REPLY_SG : BC_REPLY) : (sg >= 0 ? BC_TRANSACTION_SG : BC_TRANSACTION);
  wb_u32(w, cmd);
  wb_put(w, &tr, sizeof(tr));
  if (sg >= 0) wb_u64(w, sg);
}

// BC_ACQUIRE of a handle that arrived in a buffer: the buffer's own reference
// goes away with BC_FREE_BUFFER, userspace (libbinder) takes its own first.
static void wb_acquire(struct wb *w, uint32_t handle) {
  wb_u32(w, BC_ACQUIRE);
  wb_u32(w, handle);
}

static void wb_free(struct wb *w, uint64_t buffer) {
  wb_u32(w, BC_FREE_BUFFER);
  wb_u64(w, buffer);
}

static int wb_send(int fd, struct wb *w) {
  size_t wc = 0;
  int ret = bwr(fd, w->b, w->n, NULL, 0, &wc, NULL);
  if (ret < 0) printf("note: write ioctl: %s (consumed %zu of %zu)\n", strerror(errno), wc, w->n);
  w->n = 0;
  return ret;
}

// One decoded BR_ command.
struct br {
  uint32_t cmd;
  struct binder_transaction_data tr;  // BR_TRANSACTION, BR_REPLY
  uint64_t ptr, cookie;               // BR_INCREFS.., BR_DEAD_BINDER, *_DONE
  int32_t err;                        // BR_ERROR
};

// Per process: decoded commands not yet handed out, and how many of each kind
// were skipped by br_wait.
static struct br pend[128];
static int npend, pidx;
static int nskipped[64];

static int br_next(int fd, struct br *out) {
  while (pidx >= npend) {
    unsigned char buf[512];
    size_t rc = 0;
    if (bwr(fd, NULL, 0, buf, sizeof(buf), NULL, &rc) < 0) return -1;
    npend = pidx = 0;
    unsigned char *p = buf, *end = buf + rc;
    while (p + 4 <= end && npend < 128) {
      struct br *b = &pend[npend++];
      memset(b, 0, sizeof(*b));
      memcpy(&b->cmd, p, 4);
      p += 4;
      size_t sz = _IOC_SIZE(b->cmd);
      if (b->cmd == BR_TRANSACTION || b->cmd == BR_REPLY) {
        memcpy(&b->tr, p, sizeof(b->tr));
      } else if (b->cmd == BR_ERROR) {
        memcpy(&b->err, p, 4);
      } else if (sz >= 8) {
        memcpy(&b->ptr, p, 8);
        if (sz >= 16) memcpy(&b->cookie, p + 8, 8);
      }
      p += sz;
    }
  }
  *out = pend[pidx++];
  return 0;
}

// Waits for one BR_ command `want`. NOOP, TRANSACTION_COMPLETE and the
// reference-count commands are skipped (counted in nskipped[_IOC_NR]); the ones
// that need an answer (INCREFS, ACQUIRE) are acked like libbinder does.
static int br_wait(int fd, uint32_t want, struct br *out) {
  for (;;) {
    struct br b;
    if (br_next(fd, &b) < 0) {
      printf("FAIL waiting for cmd %#x: read: %s\n", want, strerror(errno));
      return -1;
    }
    if (b.cmd == want) {
      *out = b;
      return 0;
    }
    nskipped[_IOC_NR(b.cmd) & 63]++;
    switch (b.cmd) {
    case BR_NOOP:
    case BR_TRANSACTION_COMPLETE:
    case BR_RELEASE:
    case BR_DECREFS:
      break;
    case BR_INCREFS:
    case BR_ACQUIRE: {
      struct wb w = {.n = 0};
      wb_u32(&w, b.cmd == BR_INCREFS ? BC_INCREFS_DONE : BC_ACQUIRE_DONE);
      wb_u64(&w, b.ptr);
      wb_u64(&w, b.cookie);
      wb_send(fd, &w);
      break;
    }
    default:
      printf("FAIL waiting for cmd %#x: got %#x\n", want, b.cmd);
      return -1;
    }
  }
}

static int ext_error(int fd, struct binder_extended_error *e) {
  memset(e, 0xff, sizeof(*e));
  return ioctl(fd, BINDER_GET_EXTENDED_ERROR, e);
}

static void enter_looper(int fd) {
  struct wb w = {.n = 0};
  wb_u32(&w, BC_ENTER_LOOPER);
  CHECK_OK(wb_send(fd, &w));
}

// Opens the device, becomes the context manager (accepting fds), enters the
// looper.
static int become_cm(void **map) {
  int fd = bopen(map);
  struct flat_binder_object obj;
  memset(&obj, 0, sizeof(obj));
  obj.flags = FLAT_BINDER_FLAG_ACCEPTS_FDS;
  if (ioctl(fd, BINDER_SET_CONTEXT_MGR_EXT, &obj) < 0) {
    printf("FAIL SET_CONTEXT_MGR_EXT: %s\n", strerror(errno));
    _exit(1);
  }
  struct wb w = {.n = 0};
  wb_u32(&w, BC_ENTER_LOOPER);
  if (wb_send(fd, &w) < 0) _exit(1);
  return fd;
}

// Sends the reply of a server: frees the transaction's buffer and replies.
static void srv_reply(int fd, const struct br *b, const void *data, size_t dsz,
                      const binder_size_t *offs, size_t osz) {
  struct wb w = {.n = 0};
  wb_free(&w, b->tr.data.ptr.buffer);
  wb_txn(&w, 1, 0, 0, 0, data, dsz, offs, osz, -1);
  wb_send(fd, &w);
}

// Server codes shared by the cases.
#define SRV_NODE 0x10   // reply with a BINDER object (ptr 0x3000+n, cookie 0x4000+n, no ACCEPTS_FDS)
#define SRV_EMPTY 0x11  // reply with nothing
#define SRV_EXIT 0x12   // exit at once (also oneway)

// A context manager that serves SRV_* codes until killed; frees oneway buffers.
// Never returns.
static void generic_server(int ready_fd) {
  prctl(PR_SET_PDEATHSIG, SIGKILL);
  alarm(100);
  npend = pidx = 0;
  int fd = become_cm(NULL);
  if (write(ready_fd, "r", 1) != 1) _exit(1);
  int n = 0;
  for (;;) {
    struct br b;
    if (br_wait(fd, BR_TRANSACTION, &b) < 0) _exit(1);
    if (b.tr.flags & TF_ONE_WAY) {
      struct wb w = {.n = 0};
      wb_free(&w, b.tr.data.ptr.buffer);
      wb_send(fd, &w);
      if (b.tr.code == SRV_EXIT) _exit(0);
      continue;
    }
    if (b.tr.code == SRV_NODE) {
      struct {
        struct flat_binder_object o;
      } d;
      memset(&d, 0, sizeof(d));
      d.o.hdr.type = BINDER_TYPE_BINDER;
      d.o.binder = 0x3000 + n;
      d.o.cookie = 0x4000 + n;
      n++;
      binder_size_t off = 0;
      srv_reply(fd, &b, &d, sizeof(d), &off, sizeof(off));
    } else if (b.tr.code == SRV_EXIT) {
      _exit(0);
    } else {
      srv_reply(fd, &b, NULL, 0, NULL, 0);
    }
  }
}

// Forks generic_server and waits until it is the context manager.
static pid_t start_generic_server(void) {
  int p[2];
  if (pipe(p) < 0) exit(1);
  pid_t pid = fork();
  if (pid == 0) {
    close(p[0]);
    generic_server(p[1]);
  }
  close(p[1]);
  char c;
  if (read(p[0], &c, 1) != 1) {
    printf("FAIL server did not become ready\n");
    exit(1);
  }
  close(p[0]);
  return pid;
}

// Sends one two-way transaction (flat data, no objects) and waits for its
// outcome: returns the final BR_ (BR_REPLY, BR_FAILED_REPLY, BR_DEAD_REPLY), the
// reply in *out.
static uint32_t txn_outcome(int fd, uint32_t target, uint32_t code, const void *data, size_t dsz,
                            const binder_size_t *offs, size_t osz, long sg, struct br *out) {
  struct wb w = {.n = 0};
  wb_txn(&w, 0, target, code, 0, data, dsz, offs, osz, sg);
  if (wb_send(fd, &w) < 0) return 0;
  for (;;) {
    struct br b;
    if (br_next(fd, &b) < 0) {
      printf("FAIL txn_outcome read: %s\n", strerror(errno));
      return 0;
    }
    if (b.cmd == BR_REPLY || b.cmd == BR_FAILED_REPLY || b.cmd == BR_DEAD_REPLY) {
      *out = b;
      return b.cmd;
    }
    if (b.cmd == BR_INCREFS || b.cmd == BR_ACQUIRE) {
      struct wb a = {.n = 0};
      wb_u32(&a, b.cmd == BR_INCREFS ? BC_INCREFS_DONE : BC_ACQUIRE_DONE);
      wb_u64(&a, b.ptr);
      wb_u64(&a, b.cookie);
      wb_send(fd, &a);
    }
  }
}

#endif
