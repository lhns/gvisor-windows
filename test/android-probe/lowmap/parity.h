// Helpers for the Linux parity cases (test/parity/README in run.sh): each case
// is one static C program, run as root in a privileged container natively
// (runc, the control) and under runsc from this tree. Exit 0 passes, 77 skips,
// anything else fails.
#ifndef PARITY_H
#define PARITY_H

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int parity_failed;

// CHECK(cond, fmt, ...): records a failure and goes on.
#define CHECK(cond, ...)                                              \
  do {                                                                \
    if (!(cond)) {                                                    \
      int e_ = errno;                                                 \
      printf("FAIL %s:%d: %s: ", __FILE__, __LINE__, #cond);          \
      printf(__VA_ARGS__);                                            \
      printf(" (errno %d %s)\n", e_, strerror(e_));                   \
      parity_failed = 1;                                              \
    }                                                                 \
  } while (0)

// CHECK_ERRNO(expr, want): expr must return -1 with errno want.
#define CHECK_ERRNO(expr, want)                                       \
  do {                                                                \
    errno = 0;                                                        \
    long r_ = (long)(expr);                                           \
    int e_ = errno;                                                   \
    if (r_ != -1 || e_ != (want)) {                                   \
      printf("FAIL %s:%d: %s: got %ld errno %d (%s), want -1 errno %d (%s)\n", \
             __FILE__, __LINE__, #expr, r_, e_, strerror(e_), (want), \
             strerror(want));                                         \
      parity_failed = 1;                                              \
    }                                                                 \
  } while (0)

// CHECK_OK(expr): expr must not return -1.
#define CHECK_OK(expr)                                                \
  do {                                                                \
    errno = 0;                                                        \
    long r_ = (long)(expr);                                           \
    if (r_ == -1) {                                                   \
      int e_ = errno;                                                 \
      printf("FAIL %s:%d: %s: errno %d (%s)\n", __FILE__, __LINE__,   \
             #expr, e_, strerror(e_));                                \
      parity_failed = 1;                                              \
    }                                                                 \
  } while (0)

#define SKIP(...)                                                     \
  do {                                                                \
    printf("SKIP: ");                                                 \
    printf(__VA_ARGS__);                                              \
    printf("\n");                                                     \
    exit(77);                                                         \
  } while (0)

#define PARITY_DONE() return parity_failed ? 1 : 0

#endif
