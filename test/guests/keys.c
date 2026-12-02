// keyctl(2) results must match Linux: special key IDs, errors, unknown operations.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define OK 0 // success; any other want is an errno

static int bad;

static long kc(long op, long a, long b, long c) {
  long r = syscall(SYS_keyctl, op, a, b, c, 0);
  return r < 0 ? -errno : r;
}

static void check(const char *op, long id, long got, long want) {
  int match = want == OK ? got >= 0 : got == want;
  if (match) return;
  printf("keys: %s %ld: got %ld want %ld\n", op, id, got, want);
  bad = 1;
}

int main(void) {
  static const long ids[] = {0, -1, -2, -3, -4, -5, -6, -7, -8, -9, 12345};
  static const long want_get[] = {-EINVAL, -ENOKEY, -ENOKEY, OK, OK, OK, -EINVAL, -ENOKEY, -ENOKEY, -EINVAL, -ENOKEY};
  static const long want_read[] = {-ENOKEY, -ENOKEY, -ENOKEY, OK, OK, OK, -ENOKEY, -ENOKEY, -ENOKEY, -ENOKEY, -ENOKEY};
  char buf[256];
  for (unsigned i = 0; i < sizeof ids / sizeof *ids; i++) {
    long r = kc(0, ids[i], 0, 0);
    check("get", ids[i], r, want_get[i]);
    if (want_get[i] == OK && r <= 0) check("get", ids[i], r, -1000);
    check("describe", ids[i], kc(6, ids[i], (long)buf, sizeof buf), want_get[i]);
    check("read", ids[i], kc(11, ids[i], (long)buf, sizeof buf), want_read[i]);
  }
  check("op", 999, kc(999, 0, 0, 0), -EOPNOTSUPP);
  check("op", -1, kc(-1, 0, 0, 0), -EOPNOTSUPP);
  check("op", 33, kc(33, 0, 0, 0), -EOPNOTSUPP);
  // Operation 0 with id 0 and create=0.
  check("get0", 0, kc(0, 0, 0, 0), -EINVAL);

  long u = kc(0, -4, 0, 0), s = kc(0, -5, 0, 0);
  if (u <= 0 || u != kc(0, -4, 0, 0)) { printf("keys: user keyring id not stable: %ld\n", u); bad = 1; }
  if (s <= 0 || s == u) { printf("keys: user session keyring id %ld vs user %ld\n", s, u); bad = 1; }
  long n = kc(6, -4, (long)buf, sizeof buf - 1);
  if (n <= 0) {
    printf("keys: describe -4: %ld\n", n);
    bad = 1;
  } else {
    char tail[32];
    snprintf(tail, sizeof tail, "_uid.%u", getuid());
    size_t l = strlen(buf), t = strlen(tail);
    if (strncmp(buf, "keyring;", 8) != 0 || l < t || strcmp(buf + l - t, tail) != 0) {
      printf("keys: describe -4: %s\n", buf);
      bad = 1;
    }
  }
  if (bad) return 1;
  printf("keys ok\n");
  return 0;
}
