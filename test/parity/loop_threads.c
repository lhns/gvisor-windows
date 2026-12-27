// Loop devices are added and removed while others are opened (the Sentry's
// device registry and the loop registry must not deadlock).
#include <pthread.h>
#include <time.h>

#include "loop_util.h"

static volatile int stop;
static int opened;

static void *opener(void *arg) {
  const char *dev = arg;
  while (!stop) {
    int fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
      printf("FAIL open %s: %s\n", dev, strerror(errno));
      parity_failed = 1;
      return NULL;
    }
    close(fd);
    opened++;
  }
  return NULL;
}

int main(void) {
  char dev[64];
  int idx = lu_get_free(dev, sizeof(dev));
  CHECK_OK(idx);
  if (idx < 0) PARITY_DONE();
  int cfd = open("/dev/loop-control", O_RDWR | O_CLOEXEC);
  CHECK_OK(cfd);

  pthread_t th[3];
  for (int i = 0; i < 3; i++) pthread_create(&th[i], NULL, opener, dev);
  // The openers must be running before the storm (thread start can be slower
  // than 400 ioctls, as on the Windows engine).
  for (int w = 0; !opened && !parity_failed && w < 10000; w++) nanosleep(&(struct timespec){0, 1000000}, NULL);
  for (int round = 0; round < 2; round++) {
    for (int n = 500; n < 600; n++) {
      CHECK(ioctl(cfd, LOOP_CTL_ADD, n) == n, "ADD %d", n);
    }
    for (int n = 500; n < 600; n++) {
      CHECK_OK(ioctl(cfd, LOOP_CTL_REMOVE, n));
    }
  }
  stop = 1;
  for (int i = 0; i < 3; i++) pthread_join(th[i], NULL);
  CHECK(opened > 0, "no open completed");
  close(cfd);
  CHECK_OK(lu_remove(idx));
  if (idx < 8) {  // loop0..7 exist at boot and the cases share the native host
    int cc = open("/dev/loop-control", O_RDWR | O_CLOEXEC);
    ioctl(cc, LOOP_CTL_ADD, idx);
    close(cc);
  }
  unlink(dev);
  PARITY_DONE();
}
