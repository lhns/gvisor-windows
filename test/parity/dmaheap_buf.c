// The dma-buf file returned by /dev/dma_heap/system (ADR 0083), as Linux 6.6
// drivers/dma-buf/dma-buf.c and heaps/system_heap.c: mmap (bounds, sharing
// across mappings, fork and SCM_RIGHTS, MAP_PRIVATE), llseek, read/write,
// DMA_BUF_IOCTL_SYNC, DMA_BUF_SET_NAME, fdinfo, unknown ioctls.
// parity-runsc-flags: --binder
#define _GNU_SOURCE
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include "dmaheap.h"

static char* map(int fd, size_t len, off_t off, int prot, int flags) {
  void* p = mmap(NULL, len, prot, flags, fd, off);
  return p == MAP_FAILED ? NULL : p;
}

static void mmap_rules(int heap) {
  int fd = dh_alloc_fd(heap, 2 * DH_PAGE, O_RDWR | O_CLOEXEC);
  CHECK(fd >= 0, "alloc");
  if (fd < 0) return;

  // Within the size: ok, at any page offset. Beyond it: EINVAL.
  char* a = map(fd, 2 * DH_PAGE, 0, PROT_READ | PROT_WRITE, MAP_SHARED);
  CHECK(a != NULL, "mmap shared 2 pages");
  char* b = map(fd, DH_PAGE, DH_PAGE, PROT_READ | PROT_WRITE, MAP_SHARED);
  CHECK(b != NULL, "mmap shared page 1");
  errno = 0;
  CHECK(mmap(NULL, 3 * DH_PAGE, PROT_READ, MAP_SHARED, fd, 0) == MAP_FAILED && errno == EINVAL,
        "mmap beyond size must be EINVAL");
  errno = 0;
  CHECK(mmap(NULL, 2 * DH_PAGE, PROT_READ, MAP_SHARED, fd, DH_PAGE) == MAP_FAILED && errno == EINVAL,
        "mmap offset+len beyond size must be EINVAL");
  errno = 0;
  CHECK(mmap(NULL, DH_PAGE, PROT_READ, MAP_SHARED, fd, 2 * DH_PAGE) == MAP_FAILED && errno == EINVAL,
        "mmap offset at size must be EINVAL");

  // Shared writes are visible through every mapping, and start zeroed.
  if (a && b) {
    CHECK(a[0] == 0 && a[DH_PAGE] == 0 && b[0] == 0, "fresh buffer not zero");
    a[DH_PAGE + 5] = 'x';
    CHECK(b[5] == 'x', "write through one mapping not visible in another");
    b[7] = 'y';
    CHECK(a[DH_PAGE + 7] == 'y', "write through the other mapping not visible");
  }

  // Fork: parent and child share the buffer.
  if (a) {
    a[0] = 'p';
    pid_t pid = fork();
    if (pid == 0) {
      _exit(a[0] == 'p' ? (a[1] = 'c', 0) : 1);
    }
    int ws = 0;
    CHECK(waitpid(pid, &ws, 0) == pid && WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "child ws %d", ws);
    CHECK(a[1] == 'c', "child write after fork not visible");
  }

  // SCM_RIGHTS: the received fd maps the same memory.
  int sv[2];
  CHECK_OK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
  char dummy = 'm';
  struct iovec iov = {&dummy, 1};
  char cbuf[CMSG_SPACE(sizeof(int))];
  memset(cbuf, 0, sizeof(cbuf));
  struct msghdr mh = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof(cbuf)};
  struct cmsghdr* cm = CMSG_FIRSTHDR(&mh);
  cm->cmsg_level = SOL_SOCKET;
  cm->cmsg_type = SCM_RIGHTS;
  cm->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(cm), &fd, sizeof(int));
  CHECK(sendmsg(sv[0], &mh, 0) == 1, "sendmsg");
  memset(cbuf, 0, sizeof(cbuf));
  mh.msg_controllen = sizeof(cbuf);
  CHECK(recvmsg(sv[1], &mh, 0) == 1, "recvmsg");
  cm = CMSG_FIRSTHDR(&mh);
  int got = -1;
  if (cm && cm->cmsg_type == SCM_RIGHTS) memcpy(&got, CMSG_DATA(cm), sizeof(int));
  CHECK(got >= 0 && got != fd, "received fd %d", got);
  if (got >= 0) {
    char* c = map(got, 2 * DH_PAGE, 0, PROT_READ | PROT_WRITE, MAP_SHARED);
    CHECK(c != NULL, "mmap of received fd");
    if (c && a) {
      CHECK(c[0] == 'p' && c[1] == 'c', "received fd maps different memory");
      c[100] = 'z';
      CHECK(a[100] == 'z', "write via received fd not visible");
      munmap(c, 2 * DH_PAGE);
    }
    close(got);
  }
  close(sv[0]);
  close(sv[1]);

  // The mapping outlives the fd.
  close(fd);
  if (a) {
    CHECK(a[0] == 'p', "mapping lost after close");
    munmap(a, 2 * DH_PAGE);
  }
  if (b) munmap(b, DH_PAGE);
}

// system_heap_mmap uses remap_pfn_range per page, which refuses a private
// (COW) mapping that is not the whole of one call: only one page works.
static void private_mmap(int heap) {
  int fd = dh_alloc_fd(heap, 2 * DH_PAGE, O_RDWR | O_CLOEXEC);
  CHECK(fd >= 0, "alloc");
  if (fd < 0) return;
  errno = 0;
  CHECK(mmap(NULL, 2 * DH_PAGE, PROT_READ, MAP_PRIVATE, fd, 0) == MAP_FAILED && errno == EINVAL,
        "private 2-page mapping must be EINVAL");
  char* s = map(fd, 2 * DH_PAGE, 0, PROT_READ | PROT_WRITE, MAP_SHARED);
  char* p = map(fd, DH_PAGE, 0, PROT_READ | PROT_WRITE, MAP_PRIVATE);
  CHECK(p != NULL, "private 1-page mapping");
  if (s && p) {
    s[0] = 's';
    p[0] = 'p';  // copy on write
    CHECK(s[0] == 's', "private write leaked into the buffer");
    CHECK(p[0] == 'p', "private write lost");
  }
  if (s) munmap(s, 2 * DH_PAGE);
  if (p) munmap(p, DH_PAGE);
  close(fd);

  // A read-only fd cannot be mapped writable and shared.
  fd = dh_alloc_fd(heap, DH_PAGE, O_RDONLY);
  CHECK(fd >= 0, "alloc rdonly");
  if (fd >= 0) {
    errno = 0;
    CHECK(mmap(NULL, DH_PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED && errno == EACCES,
          "rdonly fd shared write mapping must be EACCES");
    CHECK(map(fd, DH_PAGE, 0, PROT_READ, MAP_SHARED) != NULL, "rdonly fd read mapping");
    close(fd);
  }
}

static void file_ops(int heap) {
  int fd = dh_alloc_fd(heap, 3 * DH_PAGE, O_RDWR | O_CLOEXEC);
  CHECK(fd >= 0, "alloc");
  if (fd < 0) return;

  // llseek: only SEEK_SET and SEEK_END, offset 0.
  CHECK(lseek(fd, 0, SEEK_END) == 3 * DH_PAGE, "SEEK_END size");
  CHECK(lseek(fd, 0, SEEK_SET) == 0, "SEEK_SET 0");
  CHECK_ERRNO(lseek(fd, 1, SEEK_SET), EINVAL);
  CHECK_ERRNO(lseek(fd, 1, SEEK_END), EINVAL);
  CHECK_ERRNO(lseek(fd, -1, SEEK_END), EINVAL);
  CHECK_ERRNO(lseek(fd, 0, SEEK_CUR), EINVAL);
  CHECK_ERRNO(lseek(fd, 0, SEEK_DATA), EINVAL);

  // No read/write ops.
  char c = 0;
  CHECK_ERRNO(read(fd, &c, 1), EINVAL);
  CHECK_ERRNO(write(fd, &c, 1), EINVAL);

  // ftruncate: Linux's dma-buf has no setattr, so the result is that of the
  // generic path; what is fixed is the buffer, which never changes size.
  (void)ftruncate(fd, DH_PAGE);
  (void)ftruncate(fd, 8 * DH_PAGE);
  CHECK(lseek(fd, 0, SEEK_END) == 3 * DH_PAGE, "ftruncate changed the buffer size");
  errno = 0;
  CHECK(mmap(NULL, 4 * DH_PAGE, PROT_READ, MAP_SHARED, fd, 0) == MAP_FAILED && errno == EINVAL,
        "mmap past the buffer after ftruncate must be EINVAL");

  // Unknown ioctls are ENOTTY.
  CHECK_ERRNO(ioctl(fd, _IO('b', 99), 0), ENOTTY);
  CHECK_ERRNO(ioctl(fd, _IOW('b', 5, int), 0), ENOTTY);
  CHECK_ERRNO(ioctl(fd, DH_ALLOC, 0), ENOTTY);

  // poll: no fences, so it is ready at once.
  struct pollfd p = {.fd = fd, .events = POLLIN | POLLOUT};
  CHECK(poll(&p, 1, 0) == 1 && (p.revents & (POLLIN | POLLOUT)) == (POLLIN | POLLOUT),
        "poll revents %x", p.revents);
  close(fd);
}

static void sync_ioctl(int heap) {
  int fd = dh_alloc_fd(heap, DH_PAGE, O_RDWR | O_CLOEXEC);
  CHECK(fd >= 0, "alloc");
  if (fd < 0) return;
  static const uint64_t ok[] = {
      DH_SYNC_START | DH_SYNC_READ, DH_SYNC_START | DH_SYNC_WRITE, DH_SYNC_START | DH_SYNC_RW,
      DH_SYNC_END | DH_SYNC_READ,   DH_SYNC_END | DH_SYNC_WRITE,   DH_SYNC_END | DH_SYNC_RW};
  for (unsigned i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) {
    struct dh_sync s = {ok[i]};
    CHECK_OK(ioctl(fd, DH_IOCTL_SYNC, &s));
  }
  // Neither read nor write, or unknown bits.
  static const uint64_t bad[] = {0, DH_SYNC_END, 1 << 3, 1 << 8, 1ull << 63, DH_SYNC_RW | (1 << 3)};
  for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    struct dh_sync s = {bad[i]};
    CHECK_ERRNO(ioctl(fd, DH_IOCTL_SYNC, &s), EINVAL);
  }
  CHECK_ERRNO(ioctl(fd, DH_IOCTL_SYNC, (void*)8), EFAULT);
  close(fd);
}

static int fdinfo_line(int fd, const char* key, char* out, size_t n) {
  char path[64], buf[2048];
  snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
  int f = open(path, O_RDONLY);
  if (f < 0) return -1;
  ssize_t r = read(f, buf, sizeof(buf) - 1);
  close(f);
  if (r <= 0) return -1;
  buf[r] = 0;
  size_t kl = strlen(key);
  for (char* l = buf; l && *l;) {
    char* nl = strchr(l, '\n');
    if (nl) *nl = 0;
    if (strncmp(l, key, kl) == 0 && l[kl] == ':' && l[kl + 1] == '\t') {
      snprintf(out, n, "%s", l + kl + 2);
      return 0;
    }
    l = nl ? nl + 1 : NULL;
  }
  return -1;
}

static void name_and_fdinfo(int heap) {
  int fd = dh_alloc_fd(heap, 2 * DH_PAGE, O_RDWR | O_CLOEXEC);
  CHECK(fd >= 0, "alloc");
  if (fd < 0) return;
  char v[128];
  CHECK(fdinfo_line(fd, "size", v, sizeof(v)) == 0 && strcmp(v, "8192") == 0, "fdinfo size '%s'", v);
  CHECK(fdinfo_line(fd, "exp_name", v, sizeof(v)) == 0 && strcmp(v, "system") == 0, "fdinfo exp_name '%s'", v);
  CHECK(fdinfo_line(fd, "count", v, sizeof(v)) == 0, "fdinfo count missing");
  CHECK(fdinfo_line(fd, "name", v, sizeof(v)) != 0, "fdinfo name before SET_NAME");
  CHECK(fdinfo_line(fd, "pos", v, sizeof(v)) == 0, "fdinfo pos missing");

  // Both ioctl encodings (u32 and u64 size) set the name; the argument is a
  // user pointer to a NUL-terminated string of at most 31 characters.
  CHECK_OK(ioctl(fd, DH_SET_NAME_B, "codec2-linear"));
  CHECK(fdinfo_line(fd, "name", v, sizeof(v)) == 0 && strcmp(v, "codec2-linear") == 0, "name '%s'", v);
  CHECK_OK(ioctl(fd, DH_SET_NAME_A, "second"));
  CHECK(fdinfo_line(fd, "name", v, sizeof(v)) == 0 && strcmp(v, "second") == 0, "name A '%s'", v);
  char max31[32];
  memset(max31, 'n', 31);
  max31[31] = 0;
  CHECK_OK(ioctl(fd, DH_SET_NAME_B, max31));
  CHECK(fdinfo_line(fd, "name", v, sizeof(v)) == 0 && strcmp(v, max31) == 0, "31-char name '%s'", v);
  char long32[33];
  memset(long32, 'n', 32);
  long32[32] = 0;
  CHECK_ERRNO(ioctl(fd, DH_SET_NAME_B, long32), EINVAL);
  CHECK(fdinfo_line(fd, "name", v, sizeof(v)) == 0 && strcmp(v, max31) == 0, "failed SET_NAME changed the name");
  CHECK_ERRNO(ioctl(fd, DH_SET_NAME_B, (void*)8), EFAULT);
  // The empty string clears it to an empty name.
  CHECK_OK(ioctl(fd, DH_SET_NAME_B, ""));
  close(fd);
}

int main(void) {
  int heap = dh_open_heap();
  CHECK(heap >= 0, "open heap");
  if (heap < 0) PARITY_DONE();
  mmap_rules(heap);
  private_mmap(heap);
  file_ops(heap);
  sync_ioctl(heap);
  name_and_fdinfo(heap);
  close(heap);
  PARITY_DONE();
}
