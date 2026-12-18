// Absolute deadlines must never be reached early (POSIX: an absolute sleep or timer
// returns at or after the deadline). Many short absolute waits on MONOTONIC and
// REALTIME, by clock_nanosleep and by timerfd; after each, the clock is read twice:
// through the vDSO (clock_gettime) and through the Sentry (the raw syscall). A wake
// early by both readers is a timer that fired early; early by the vDSO alone is an
// offset between the guest's clock and the Sentry's (node sentry-abs-sleep-wakes-early).
// Prints the counts and the worst earliness; "earlywake ok" if nothing woke early.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#define N 150

static double ns(struct timespec t) { return t.tv_sec * 1e9 + t.tv_nsec; }

static struct timespec vdso(clockid_t c) {
	struct timespec t;
	clock_gettime(c, &t);
	return t;
}

static struct timespec raw(clockid_t c) {
	struct timespec t;
	syscall(SYS_clock_gettime, c, &t);
	return t;
}

struct ewstat {
	int early_vdso, early_raw;
	double worst_vdso, worst_raw; // ms before the deadline
};

static void note(struct ewstat *s, clockid_t c, struct timespec dl) {
	struct timespec tv = vdso(c), tr = raw(c);
	double ev = (ns(dl) - ns(tv)) / 1e6, er = (ns(dl) - ns(tr)) / 1e6;
	if (ev > 0) {
		s->early_vdso++;
		if (ev > s->worst_vdso) s->worst_vdso = ev;
	}
	if (er > 0) {
		s->early_raw++;
		if (er > s->worst_raw) s->worst_raw = er;
	}
}

static struct timespec deadline(clockid_t c, long us) {
	struct timespec t = vdso(c);
	t.tv_nsec += us * 1000;
	while (t.tv_nsec >= 1000000000) {
		t.tv_nsec -= 1000000000;
		t.tv_sec++;
	}
	return t;
}

static int report(const char *what, struct ewstat *s) {
	if (s->early_vdso + s->early_raw == 0) return 0; // (the output is "earlywake ok" alone when nothing woke early)
	printf("%-28s early by vdso %3d/%d (worst %.3f ms), by the Sentry's clock %3d/%d (worst %.3f ms)\n", what,
	       s->early_vdso, N, s->worst_vdso, s->early_raw, N, s->worst_raw);
	return s->early_vdso + s->early_raw;
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	clockid_t ids[] = {CLOCK_MONOTONIC, CLOCK_REALTIME};
	const char *names[] = {"MONOTONIC", "REALTIME"};
	int bad = 0;
	srand(1);
	for (int i = 0; i < 2; i++) {
		struct ewstat sl = {0}, tf = {0};
		char w[64];
		for (int k = 0; k < N; k++) {
			struct timespec dl = deadline(ids[i], 1000 + rand() % 29000); // 1 to 30 ms ahead
			while (clock_nanosleep(ids[i], TIMER_ABSTIME, &dl, NULL) != 0) {
			}
			note(&sl, ids[i], dl);
		}
		snprintf(w, sizeof w, "clock_nanosleep abs %s", names[i]);
		bad += report(w, &sl);
		int fd = timerfd_create(ids[i], 0);
		for (int k = 0; k < N; k++) {
			struct itimerspec its = {{0, 0}, deadline(ids[i], 1000 + rand() % 29000)};
			timerfd_settime(fd, TFD_TIMER_ABSTIME, &its, NULL);
			uint64_t n;
			if (read(fd, &n, sizeof n) != sizeof n) {
				printf("timerfd read failed\n");
				return 1;
			}
			note(&tf, ids[i], its.it_value);
		}
		close(fd);
		snprintf(w, sizeof w, "timerfd abs %s", names[i]);
		bad += report(w, &tf);
	}
	if (bad) return 1;
	printf("earlywake ok\n");
	return 0;
}
