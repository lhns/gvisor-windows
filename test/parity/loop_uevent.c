// Kernel uevents of loop devices (ADR 0078): add on LOOP_CTL_ADD, change on
// LOOP_CONFIGURE, remove on LOOP_CTL_REMOVE, to group 1 of the uevent sockets,
// and the uevent attribute of the block device. Every kernel message seen is
// printed (the native log shows which change events Linux sends).
#include <linux/netlink.h>
#include <poll.h>
#include <sys/socket.h>

#include "loop_util.h"

#define IMG "/tmp/loop_uevent.img"

// ev is one kernel uevent: the NUL-separated message, split at the first NUL
// into "ACTION@DEVPATH" and the environment.
struct ev {
  char buf[4096];
  ssize_t n;
};

static const char *ev_get(const struct ev *e, const char *key) {
  size_t kl = strlen(key);
  for (ssize_t i = 0; i < e->n;) {
    const char *s = e->buf + i;
    if (strncmp(s, key, kl) == 0 && s[kl] == '=') return s + kl + 1;
    i += strlen(s) + 1;
  }
  return NULL;
}

static void ev_print(const char *what, const struct ev *e) {
  char t[4096];
  memcpy(t, e->buf, e->n);
  for (ssize_t i = 0; i + 1 < e->n; i++)
    if (!t[i]) t[i] = '|';
  t[e->n] = 0;
  printf("EVENT (%s): %s\n", what, t);
}

static int ends_with(const char *s, const char *suffix) {
  size_t a = strlen(s), b = strlen(suffix);
  return a >= b && strcmp(s + a - b, suffix) == 0;
}

// next_for reads kernel messages until one is for block device loopN, or
// timeout_ms passes without a message. Others are printed and skipped.
static int next_for(int s, int idx, int timeout_ms, struct ev *e) {
  char suffix[32];
  snprintf(suffix, sizeof(suffix), "/block/loop%d", idx);
  for (;;) {
    struct pollfd p = {.fd = s, .events = POLLIN};
    if (poll(&p, 1, timeout_ms) <= 0) return 0;
    struct sockaddr_nl from;
    socklen_t fl = sizeof(from);
    e->n = recvfrom(s, e->buf, sizeof(e->buf) - 1, 0, (struct sockaddr *)&from, &fl);
    if (e->n <= 0) return 0;
    e->buf[e->n] = 0;
    if (from.nl_pid != 0) continue;  // userspace (udev) message
    const char *dp = ev_get(e, "DEVPATH");
    ev_print(dp && ends_with(dp, suffix) ? "match" : "other", e);
    if (dp && ends_with(dp, suffix)) return 1;
  }
}

static void drain(int s, int idx, const char *what) {
  struct ev e;
  while (next_for(s, idx, 300, &e)) printf("  (%s) %s\n", what, ev_get(&e, "ACTION"));
}

static int readfile(const char *p, char *buf, size_t n) {
  int fd = open(p, O_RDONLY);
  if (fd < 0) return -1;
  ssize_t r = read(fd, buf, n - 1);
  close(fd);
  if (r < 0) return -1;
  buf[r] = 0;
  return (int)r;
}

static void check_event(const struct ev *e, const char *action, int idx) {
  char v[32];
  const char *s = ev_get(e, "ACTION");
  CHECK(s && strcmp(s, action) == 0, "ACTION %s, want %s", s ? s : "(none)", action);
  s = ev_get(e, "DEVPATH");
  snprintf(v, sizeof(v), "/block/loop%d", idx);
  CHECK(s && s[0] == '/' && ends_with(s, v), "DEVPATH %s", s ? s : "(none)");
  s = ev_get(e, "SUBSYSTEM");
  CHECK(s && strcmp(s, "block") == 0, "SUBSYSTEM %s", s ? s : "(none)");
  snprintf(v, sizeof(v), "loop%d", idx);
  s = ev_get(e, "DEVNAME");
  CHECK(s && strcmp(s, v) == 0, "DEVNAME %s", s ? s : "(none)");
  s = ev_get(e, "MAJOR");
  CHECK(s && strcmp(s, "7") == 0, "MAJOR %s", s ? s : "(none)");
  snprintf(v, sizeof(v), "%d", idx);
  s = ev_get(e, "MINOR");
  CHECK(s && strcmp(s, v) == 0, "MINOR %s", s ? s : "(none)");
  s = ev_get(e, "DEVTYPE");
  CHECK(s && strcmp(s, "disk") == 0, "DEVTYPE %s", s ? s : "(none)");
  CHECK(ev_get(e, "SEQNUM") != NULL, "SEQNUM");
}

int main(void) {
  int s = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
  struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = 1};
  CHECK_OK(s);
  CHECK_OK(bind(s, (struct sockaddr *)&a, sizeof(a)));

  int w = open(IMG, O_CREAT | O_TRUNC | O_WRONLY, 0644);
  CHECK_OK(w);
  char blk[4096] = {1};
  CHECK(write(w, blk, sizeof(blk)) == sizeof(blk), "write backing");
  close(w);

  int cfd = open("/dev/loop-control", O_RDWR | O_CLOEXEC);
  CHECK_OK(cfd);
  int idx = -1;
  for (int i = 100; i < 200 && idx < 0; i++)
    if (ioctl(cfd, LOOP_CTL_ADD, i) == i) idx = i;
  CHECK(idx > 0, "no free loop index");
  if (idx < 0) PARITY_DONE();

  struct ev e;
  CHECK(next_for(s, idx, 5000, &e), "no add event");
  if (e.n > 0) check_event(&e, "add", idx);
  drain(s, idx, "after add");

  // The uevent attribute reads as the device-specific environment.
  char p[96], buf[512], want[64];
  snprintf(p, sizeof(p), "/sys/devices/virtual/block/loop%d/uevent", idx);
  CHECK(readfile(p, buf, sizeof(buf)) > 0, "read %s", p);
  printf("UEVENT FILE:\n%s", buf);
  snprintf(want, sizeof(want), "MAJOR=7\nMINOR=%d\nDEVNAME=loop%d\nDEVTYPE=disk\n", idx, idx);
  CHECK(strncmp(buf, want, strlen(want)) == 0, "uevent file: %s", buf);
  snprintf(p, sizeof(p), "/sys/block/loop%d/uevent", idx);
  CHECK(readfile(p, buf, sizeof(buf)) > 0 && strncmp(buf, want, strlen(want)) == 0, "uevent via /sys/block: %s", buf);

  char dev[64];
  snprintf(dev, sizeof(dev), "/tmp/loop_uevent_dev");
  unlink(dev);
  CHECK_OK(mknod(dev, S_IFBLK | 0660, makedev(7, idx)));
  int fd = open(dev, O_RDWR | O_CLOEXEC);
  CHECK_OK(fd);
  int back = open(IMG, O_RDONLY | O_CLOEXEC);
  CHECK_OK(back);
  CHECK_OK(lu_configure(fd, back, 0, 0, LO_FLAGS_READ_ONLY, 0, IMG));
  int got_change = 0;
  while (next_for(s, idx, got_change ? 300 : 5000, &e)) {
    if (ev_get(&e, "ACTION") && strcmp(ev_get(&e, "ACTION"), "change") == 0) {
      if (!got_change) check_event(&e, "change", idx);
      got_change = 1;
    }
  }
  CHECK(got_change, "no change event after LOOP_CONFIGURE");

  // Natively LOOP_CLR_FD on a device that is open elsewhere (udev probes it
  // after the change event) is deferred to the last close, which is when the
  // second change event comes. Either way: change events, then remove.
  CHECK_OK(ioctl(fd, LOOP_CLR_FD, 0));
  close(fd);
  close(back);
  int changes = 0;
  while (next_for(s, idx, 1000, &e)) {
    if (ev_get(&e, "ACTION") && strcmp(ev_get(&e, "ACTION"), "change") == 0) changes++;
  }
  printf("change events after LOOP_CLR_FD: %d\n", changes);
  CHECK(changes >= 1, "no change event after LOOP_CLR_FD");

  // The device may still be held for a moment by udev: retry EBUSY.
  int r = -1;
  for (int i = 0; i < 50; i++) {
    r = ioctl(cfd, LOOP_CTL_REMOVE, idx);
    if (r >= 0 || errno != EBUSY) break;
    usleep(100000);
  }
  CHECK_OK(r);
  int removed = 0;
  while (!removed && next_for(s, idx, 5000, &e)) {
    if (strcmp(ev_get(&e, "ACTION"), "remove") == 0) {
      check_event(&e, "remove", idx);
      removed = 1;
    }
  }
  CHECK(removed, "no remove event");
  PARITY_DONE();
}
