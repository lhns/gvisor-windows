// idlefork N [SPINNERS]: how much idle processes slow the Sentry down for a busy one
// (node platform-commit-edge-stuck-engine). Measures this process's getppid rate and its
// slowest call alone, then with N children blocked in read(2) on a pipe (idle: they never
// run), each phase also with SPINNERS threads spinning in user mode (the guest threads
// that held the CPUs in cleanstorm's stuck legs). Each child is a process of its own, so
// on Windows a stub process with its own debugger loop.
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static volatile int spinning;

static void *spin(void *arg) {
	(void)arg;
	while (spinning) {
	}
	return NULL;
}

// measure prints the getppid rate over secs and the slowest single call.
static double measure(const char *phase, double secs) {
	long n = 0;
	double worst = 0, t0 = now(), end = t0 + secs, t = t0;
	while (t < end) {
		syscall(SYS_getppid);
		double t1 = now();
		if (t1 - t > worst) worst = t1 - t;
		t = t1;
		n++;
	}
	double rate = n / (t - t0);
	printf("idlefork %s: %.0f calls/s, slowest %.1f ms\n", phase, rate, worst * 1e3);
	fflush(stdout);
	return rate;
}

static double phase(const char *name, int spinners) {
	pthread_t th[64];
	if (spinners > 64) spinners = 64;
	spinning = 1;
	for (int i = 0; i < spinners; i++) pthread_create(&th[i], NULL, spin, NULL);
	double r = measure(name, 3);
	spinning = 0;
	for (int i = 0; i < spinners; i++) pthread_join(th[i], NULL);
	return r;
}

int main(int argc, char **argv) {
	int n = argc > 1 ? atoi(argv[1]) : 800;
	int spinners = argc > 2 ? atoi(argv[2]) : 4;
	int p[2];
	if (pipe(p) != 0) { perror("pipe"); return 1; }
	double base = phase("alone", 0);
	double baseSpin = phase("alone+spin", spinners);
	pid_t *kids = calloc(n, sizeof(pid_t));
	double t0 = now(), tq = t0;
	for (int i = 0; i < n; i++) {
		pid_t pid = fork();
		if (pid < 0) { perror("fork"); return 1; }
		if (pid == 0) {
			char c;
			close(p[1]);
			read(p[0], &c, 1); // EOF when the parent closes its end
			_exit(0);
		}
		kids[i] = pid;
		if ((i + 1) % (n / 4 > 0 ? n / 4 : 1) == 0) {
			double t = now();
			printf("idlefork forked %d: %.1f ms each over the last %d\n", i + 1, (t - tq) * 1e3 / (n / 4 > 0 ? n / 4 : 1), n / 4 > 0 ? n / 4 : 1);
			fflush(stdout);
			tq = t;
		}
	}
	printf("idlefork %d children in %.1f s\n", n, now() - t0);
	sleep(3); // every child idle in its read
	double idle = phase("idle", 0);
	double idleSpin = phase("idle+spin", spinners);
	close(p[1]);
	for (int i = 0; i < n; i++) waitpid(kids[i], NULL, 0);
	printf("idlefork ratio %.2f, with spinners %.2f\n", idle / base, baseSpin > 0 ? idleSpin / baseSpin : 0);
	printf("idlefork ok\n");
	return 0;
}
