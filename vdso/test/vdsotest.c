// vdsotest: runs a built vDSO (vdso_amd64.so) on Linux against a parameter page
// it controls, as the Sentry maps it: the page, then the file as it is (its
// layout in the file is its layout in memory, check_vdso.py). The vDSO's
// fallback system calls reach the host kernel, so a value from the host's
// clock means the vDSO took its fallback and a value near the page's marker
// means it computed the time itself.
//
// Checks: with an even count every entry computes the time; with the count held
// odd (a parameter write that does not end) every entry returns the host's
// clock within bounded time instead of spinning (gvisor-windows node
// platform-vdso-reader-bound); with the clocks not ready it falls back. Prints
// the cost of a call on each path.
//
// usage: vdsotest VDSO.so
#define _GNU_SOURCE
#include <elf.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

// The parameter page (pkg/sentry/kernel/vdso.go, vdso/vdso_time.cc).
struct params {
  volatile uint64_t seq_count;
  uint64_t monotonic_ready;
  int64_t monotonic_base_cycles;
  int64_t monotonic_base_ref;
  uint64_t monotonic_frequency;
  uint64_t realtime_ready;
  int64_t realtime_base_cycles;
  int64_t realtime_base_ref;
  uint64_t realtime_frequency;
  uint64_t monotonic_raw_alias;
  uint64_t monotonic_raw_ready;
  int64_t monotonic_raw_base_cycles;
  int64_t monotonic_raw_base_ref;
  uint64_t monotonic_raw_frequency;
  int64_t boottime_offset;
};

typedef int (*cgt_fn)(clockid_t, struct timespec *);
typedef int (*gtod_fn)(struct timeval *, void *);
typedef time_t (*time_fn)(time_t *);

static struct params *P;
static cgt_fn cgt;
static gtod_fn gtod;
static time_fn tim;
static int fails;

// The marker the page's clocks start at: 1e6 s, far from both host clocks
// (a runner's uptime and the epoch time).
static const int64_t kMark = 1000000LL * 1000000000LL;
static const int64_t kSec = 1000000000LL;

static uint64_t rdtsc(void) {
  uint32_t lo, hi;
  __asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi));
  return ((uint64_t)hi << 32) | lo;
}

static int64_t ns(const struct timespec *t) { return (int64_t)t->tv_sec * kSec + t->tv_nsec; }

static int64_t host(clockid_t c) {
  struct timespec t;
  syscall(SYS_clock_gettime, c, &t);
  return ns(&t);
}

static int64_t mono(void) { return host(CLOCK_MONOTONIC); }

static void *load(const char *path) {
  int fd = open(path, O_RDONLY);
  struct stat st;
  if (fd < 0 || fstat(fd, &st)) {
    perror(path);
    exit(2);
  }
  size_t len = ((size_t)st.st_size + 4095) & ~(size_t)4095;
  uint8_t *m = mmap(0, 4096 + len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (m == MAP_FAILED || read(fd, m + 4096, st.st_size) != st.st_size) {
    perror("load");
    exit(2);
  }
  close(fd);
  if (mprotect(m + 4096, len, PROT_READ | PROT_EXEC)) {
    perror("mprotect");
    exit(2);
  }
  P = (struct params *)m;
  return m + 4096;
}

static void *sym(uint8_t *base, const char *name) {
  const Elf64_Ehdr *eh = (const Elf64_Ehdr *)base;
  const Elf64_Shdr *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
  for (int i = 0; i < eh->e_shnum; i++) {
    if (sh[i].sh_type != SHT_DYNSYM) continue;
    const Elf64_Sym *s = (const Elf64_Sym *)(base + sh[i].sh_offset);
    const char *str = (const char *)(base + sh[sh[i].sh_link].sh_offset);
    for (size_t j = 0; j < sh[i].sh_size / sizeof *s; j++)
      if (!strcmp(str + s[j].st_name, name)) return base + (s[j].st_value - 0xffffffffff700000ULL);
  }
  fprintf(stderr, "vdsotest: no symbol %s\n", name);
  exit(2);
}

// Publishes clocks that start at kMark now and count 1 ns per cycle.
static void publish(uint64_t seq) {
  int64_t now = (int64_t)rdtsc();
  P->seq_count = seq;
  P->monotonic_ready = P->realtime_ready = P->monotonic_raw_ready = 1;
  P->monotonic_base_cycles = P->realtime_base_cycles = P->monotonic_raw_base_cycles = now;
  P->monotonic_base_ref = P->realtime_base_ref = P->monotonic_raw_base_ref = kMark;
  P->monotonic_frequency = P->realtime_frequency = P->monotonic_raw_frequency = 1000000000;
  P->boottime_offset = 0;
}

// computed reports whether v is the page's clock (near kMark), else it must be
// the host's clock c (the fallback).
static int computed(int64_t v) { return v >= kMark && v < kMark + 600 * kSec; }

static void expect(const char *what, int64_t v, int want_computed, clockid_t c) {
  if (want_computed) {
    if (!computed(v)) {
      printf("FAIL %s: %lld is not the page's clock\n", what, (long long)v);
      fails++;
    }
    return;
  }
  int64_t h = host(c), d = h - v;
  if (computed(v) || d < -kSec || d > kSec) {
    printf("FAIL %s: %lld is not the host's clock (%lld)\n", what, (long long)v, (long long)h);
    fails++;
  }
}

// Every entry and clock id; want_computed for the page's clock, else the host's.
static void all(const char *tag, int want_computed) {
  static const struct {
    clockid_t id, host;
    const char *name;
  } ids[] = {
      {CLOCK_REALTIME, CLOCK_REALTIME, "realtime"},
      {CLOCK_REALTIME_COARSE, CLOCK_REALTIME, "realtime_coarse"},
      {CLOCK_MONOTONIC, CLOCK_MONOTONIC, "monotonic"},
      {CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC, "monotonic_coarse"},
      {CLOCK_BOOTTIME, CLOCK_BOOTTIME, "boottime"},
      {CLOCK_MONOTONIC_RAW, CLOCK_MONOTONIC_RAW, "monotonic_raw"},
  };
  char what[96];
  for (int alias = 0; alias < 2; alias++) {
    P->monotonic_raw_alias = alias;
    for (size_t i = 0; i < sizeof ids / sizeof ids[0]; i++) {
      struct timespec t;
      cgt(ids[i].id, &t);
      snprintf(what, sizeof what, "%s clock_gettime(%s) alias=%d", tag, ids[i].name, alias);
      // A fallback makes the system call for the clock asked for, CLOCK_MONOTONIC_RAW even when the page aliases
      // it (the Sentry then serves that call from its monotonic clock, kernel.MonotonicRawClock): on this host the
      // raw clock is the comparison, not the monotonic one, which drifts from it by the host's NTP slew.
      expect(what, ns(&t), want_computed, ids[i].host);
    }
  }
  struct timeval tv;
  gtod(&tv, 0);
  snprintf(what, sizeof what, "%s gettimeofday", tag);
  expect(what, (int64_t)tv.tv_sec * kSec + tv.tv_usec * 1000, want_computed, CLOCK_REALTIME);
  time_t s = tim(0);
  snprintf(what, sizeof what, "%s time", tag);
  // time() has one-second resolution: compare it with the host's within that.
  expect(what, (int64_t)s * kSec + (want_computed ? 0 : host(CLOCK_REALTIME) % kSec), want_computed, CLOCK_REALTIME);
}

// Nanoseconds per call of clock_gettime(c) over n calls.
static double per_call(clockid_t c, int n) {
  struct timespec t;
  int64_t t0 = mono();
  for (int i = 0; i < n; i++) cgt(c, &t);
  return (double)(mono() - t0) / n;
}

static void on_alarm(int sig) {
  (void)sig;
  static const char m[] = "FAIL: a vDSO call did not return within 10 s (the reader spins on an odd count)\n";
  if (write(1, m, sizeof m - 1)) {
  }
  _exit(1);
}

static volatile int stop;

// churn bumps the count by 2 forever: every write is instant, but a reader's two
// reads of the count rarely match.
static void *churn(void *arg) {
  (void)arg;
  while (!stop) P->seq_count += 2;
  return 0;
}

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: vdsotest VDSO.so\n");
    return 2;
  }
  uint8_t *base = load(argv[1]);
  cgt = (cgt_fn)sym(base, "__vdso_clock_gettime");
  gtod = (gtod_fn)sym(base, "__vdso_gettimeofday");
  tim = (time_fn)sym(base, "__vdso_time");
  signal(SIGALRM, on_alarm);
  alarm(10);

  // Even count, clocks ready: the vDSO computes every clock.
  publish(2);
  all("even", 1);
  double fast = per_call(CLOCK_MONOTONIC, 10000000);

  // Clocks not ready: the fallback (upstream's behavior).
  P->monotonic_ready = P->realtime_ready = P->monotonic_raw_ready = 0;
  all("not-ready", 0);

  // The count held odd: a write that never ends. Each entry must give up and
  // make the system call.
  publish(3);
  all("odd", 0);
  double odd = per_call(CLOCK_MONOTONIC, 20000);
  struct timespec t;
  int64_t s0 = mono();
  for (int i = 0; i < 20000; i++) syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &t);
  double sys = (double)(mono() - s0) / 20000;

  // The count changing all the time: every call returns, either way.
  publish(2);
  pthread_t th;
  pthread_create(&th, 0, churn, 0);
  int64_t c0 = mono();
  int ncomp = 0;
  for (int i = 0; i < 20000; i++) {
    cgt(CLOCK_MONOTONIC, &t);
    ncomp += computed(ns(&t));
  }
  double churned = (double)(mono() - c0) / 20000;
  stop = 1;
  pthread_join(th, 0);
  alarm(0);

  printf("vdsotest: ns per clock_gettime: computed %.1f, odd count %.1f (system call alone %.1f: the bound costs %.1f), "
         "changing count %.1f (%d of 20000 computed)\n",
         fast, odd, sys, odd - sys, churned, ncomp);
  if (fails) {
    printf("vdsotest: %d failures\n", fails);
    return 1;
  }
  printf("vdsotest ok\n");
  return 0;
}
