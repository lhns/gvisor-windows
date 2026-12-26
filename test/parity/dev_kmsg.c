// /dev/kmsg (char 1:11) and /proc/kmsg. Android init logs to /dev/kmsg
// through a node it mknods itself, so the device is found by major/minor.
// Linux: kernel/printk/printk.c devkmsg_*: a write adds a record (optional
// "<N>" prefix, default facility 1 level 4), a read returns one record
// "pri,seq,ts_usec,flags;text\n" (EINVAL if the buffer is too small),
// SEEK_END skips to the end, only offset 0 seeks (ESPIPE).
#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <sys/klog.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

#define NREC 4
static const char* want_text[NREC];
static unsigned want_pri[NREC] = {14, 12, 30, 13};
static int found[NREC];

static void on_record(const char* tag, char* text, unsigned pri) {
  for (int i = 0; i < NREC; i++) {
    if (strcmp(text, want_text[i]) == 0) {
      CHECK(pri == want_pri[i], "record %d: pri %u want %u", i, pri, want_pri[i]);
      CHECK(found[i] == 0, "record %d seen twice", i);
      // Order: every earlier record was already seen.
      for (int j = 0; j < i; j++) CHECK(found[j], "record %d before %d", i, j);
      found[i] = 1;
    }
  }
  (void)tag;
}

static int dmesg_restrict(void) {
  int fd = open("/proc/sys/kernel/dmesg_restrict", O_RDONLY);
  if (fd < 0) return 0;  // runsc has none: unrestricted
  char c = '0';
  if (read(fd, &c, 1) != 1) c = '0';
  close(fd);
  return c == '1';
}

int main(void) {
  umask(0);
  mkdir("/m", 0755);
  CHECK_OK(mount("tmpfs", "/m", "tmpfs", 0, ""));
  CHECK_OK(mknod("/m/kmsg", S_IFCHR | 0666, makedev(1, 11)));

  char tag[64], t[NREC][128];
  snprintf(tag, sizeof(tag), "parity-kmsg-%d", getpid());
  snprintf(t[0], sizeof(t[0]), "%s-0 with prefix", tag);
  snprintf(t[1], sizeof(t[1]), "%s-1 plain", tag);
  snprintf(t[2], sizeof(t[2]), "%s-2 facility", tag);
  snprintf(t[3], sizeof(t[3]), "%s-3 esc\\x09b\\x5cc", tag);  // tab, backslash
  for (int i = 0; i < NREC; i++) want_text[i] = t[i];

  int w = open("/m/kmsg", O_WRONLY);
  CHECK(w >= 0, "open for write");
  if (w < 0) PARITY_DONE();
  char line[160];
  snprintf(line, sizeof(line), "<6>%s-0 with prefix\n", tag);
  CHECK(write(w, line, strlen(line)) == (ssize_t)strlen(line), "write 0");
  snprintf(line, sizeof(line), "%s-1 plain\n", tag);
  CHECK(write(w, line, strlen(line)) == (ssize_t)strlen(line), "write 1");
  snprintf(line, sizeof(line), "<30>%s-2 facility\n", tag);
  CHECK(write(w, line, strlen(line)) == (ssize_t)strlen(line), "write 2");
  snprintf(line, sizeof(line), "<5>%s-3 esc\tb\\c\n", tag);
  CHECK(write(w, line, strlen(line)) == (ssize_t)strlen(line), "write 3");

  // A fresh reader starts at the oldest record and sees ours in order.
  int r = open("/m/kmsg", O_RDONLY | O_NONBLOCK);
  CHECK(r >= 0, "open for read");
  char buf[8192];
  unsigned long long last_seq = 0;
  int records = 0;
  for (;;) {
    ssize_t n = read(r, buf, sizeof(buf) - 1);
    if (n < 0 && errno == EPIPE) continue;  // overwritten: next read resyncs
    if (n < 0) {
      CHECK(errno == EAGAIN, "read: errno %d", errno);
      break;
    }
    buf[n] = 0;
    unsigned pri, c = 0;
    unsigned long long seq, ts;
    char fl;
    CHECK(sscanf(buf, "%u,%llu,%llu,%c;%n", &pri, &seq, &ts, &fl, &c) == 4 && c,
          "bad record header: %s", buf);
    if (!c) break;
    CHECK(fl == '-' || fl == 'c', "flags %c", fl);
    CHECK(records == 0 || seq > last_seq, "seq %llu after %llu", seq, last_seq);
    CHECK(n > 0 && buf[n - 1] == '\n', "record not newline-terminated");
    buf[n - 1] = 0;
    on_record(tag, buf + c, pri);
    last_seq = seq;
    records++;
  }
  for (int i = 0; i < NREC; i++) CHECK(found[i], "record %d not read back", i);
  close(r);

  // A buffer smaller than the record is EINVAL and consumes nothing.
  r = open("/m/kmsg", O_RDONLY | O_NONBLOCK);
  CHECK_ERRNO(read(r, buf, 1), EINVAL);
  CHECK(read(r, buf, sizeof(buf)) > 0, "record lost after EINVAL");

  // Only offset 0 seeks; SEEK_END skips existing records.
  CHECK_ERRNO(lseek(r, 1, SEEK_SET), ESPIPE);
  CHECK_OK(lseek(r, 0, SEEK_END));
  CHECK_ERRNO(read(r, buf, sizeof(buf)), EAGAIN);
  struct pollfd p = {r, POLLIN, 0};
  CHECK(poll(&p, 1, 0) == 0, "readable at the end");
  snprintf(line, sizeof(line), "%s-after-end\n", tag);
  CHECK(write(w, line, strlen(line)) == (ssize_t)strlen(line), "write after end");
  CHECK(poll(&p, 1, 1000) == 1 && (p.revents & POLLIN), "not readable after a write");
  ssize_t n = read(r, buf, sizeof(buf) - 1);
  CHECK(n > 0 && strstr(buf, "after-end") != NULL, "read after end: %zd", n);
  CHECK_ERRNO(read(r, buf, sizeof(buf)), EAGAIN);
  CHECK_OK(lseek(r, 0, SEEK_SET));
  CHECK(read(r, buf, sizeof(buf)) > 0, "read after SEEK_SET");
  close(r);

  // syslog(2) READ_ALL sees guest writes, as the same buffer.
  int sz = klogctl(10, NULL, 0);
  CHECK(sz > 0, "SYSLOG_ACTION_SIZE_BUFFER %d", sz);
  if (sz > 0) {
    char* all = malloc(sz + 1);
    int got = klogctl(3, all, sz);
    CHECK(got > 0, "SYSLOG_ACTION_READ_ALL %d", got);
    if (got > 0) {
      all[got] = 0;
      CHECK(strstr(all, "after-end") != NULL, "READ_ALL lacks the guest write");
    }
    free(all);
  }

  // Unprivileged: write-only is always allowed; read needs CAP_SYSLOG only
  // with dmesg_restrict.
  int restricted = dmesg_restrict();
  pid_t pid = fork();
  if (pid == 0) {
    if (setgid(1000) || setuid(1000)) _exit(2);
    int fd = open("/m/kmsg", O_WRONLY);
    if (fd < 0) _exit(3);
    close(fd);
    fd = open("/m/kmsg", O_RDONLY);
    if (restricted) _exit(fd < 0 && errno == EPERM ? 0 : 4);
    _exit(fd >= 0 ? 0 : 5);
  }
  int status = 0;
  waitpid(pid, &status, 0);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
        "unprivileged open (dmesg_restrict=%d): status %d", restricted, status);

  // /proc/kmsg: mode 0400. Not read: that would consume the host's buffer
  // natively.
  struct stat st;
  CHECK_OK(stat("/proc/kmsg", &st));
  CHECK((st.st_mode & 07777) == 0400, "/proc/kmsg mode %o", st.st_mode & 07777);
  int k = open("/proc/kmsg", O_RDONLY | O_NONBLOCK);
  CHECK(k >= 0, "open /proc/kmsg as root");
  close(k);
  PARITY_DONE();
}
