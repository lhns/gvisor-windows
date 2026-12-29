// A registered range across fork, and a context used from another process
// (ADR 0081; Linux 6.6: the child's vmas lose the registration without
// UFFD_FEATURE_EVENT_FORK; the context belongs to the creating mm).
#include "uffd.h"

int main(void) {
  sb_install();
  int fd = uffd_open();
  char *p = anon(4 * PG);
  CHECK_OK(madvise(p, 4 * PG, MADV_NOHUGEPAGE));
  p[0] = 0x55;
  CHECK_OK(uffd_register(fd, p, 4 * PG, NULL));
  char page[PG];
  memset(page, 0x66, PG);
  long long n;
  CHECK_OK(uffd_copy(fd, p + PG, page, PG, &n));

  pid_t pid = fork();
  if (pid == 0) {
    int v;
    int bad = 0;
    // Copied or shared pages are there; missing pages zero-fill (no SIGBUS).
    if (sb_read(p, &v) || v != 0x55) bad |= 1;
    if (sb_read(p + PG, &v) || v != 0x66) bad |= 2;
    if (sb_read(p + 2 * PG, &v) || v != 0) bad |= 4;
    if (sb_write(p + 3 * PG, 1)) bad |= 8;
    // The inherited descriptor still acts on the parent's address space: fill
    // the parent's page 2 from here (the source is read from this process).
    char fill[PG];
    memset(fill, 0xab, PG);
    long long m;
    if (uffd_copy(fd, p + 2 * PG, fill, PG, &m) != 0) bad |= 16;
    _exit(bad);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child status %x", st);
  int v;
  // The parent is still registered: page 3 (the child wrote its own copy)
  // faults, page 2 holds what the child copied in.
  CHECK(sb_read(p + 3 * PG, &v), "parent's page 3 must SIGBUS");
  CHECK(!sb_read(p + 2 * PG + 1, &v) && v == 0xab, "page 2: hit %d v %d", sb_hit, v);
  PARITY_DONE();
}
