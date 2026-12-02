// Calls through %fs memory (call *%fs:..., as Bun-compiled programs make them)
// under a storm of signals, so that threads are stopped inside the veneers of
// the rewrite mode: every call must arrive with its own return address and
// return. Prints "fscall storm ok" and exits 0.
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>

static volatile long ticks;
static void onalarm(int sig) { ticks++; }

__thread void *slot;     // the target, in the TLS block
void *expected;          // the return address the callee must see
static long calls, bad;

__attribute__((noinline, used)) void callee(void) {
	if (__builtin_return_address(0) != expected)
		bad++;
	calls++;
}

int main(void) {
	struct sigaction sa = {0};
	sa.sa_handler = onalarm;
	sa.sa_flags = SA_RESTART;
	sigaction(SIGALRM, &sa, 0);
	struct itimerval it = {{0, 100}, {0, 100}};
	setitimer(ITIMER_REAL, &it, 0);
	slot = (void *)callee;
	long off;
	asm("mov $slot@tpoff, %0" : "=r"(off));
	const long n = 300000;
	for (long i = 0; i < n; i++) {
		// a short form (3 bytes, a window with the instructions before it) and
		// the disp32 form (direct)
		asm volatile(
			"lea 1f(%%rip), %%rax\n\t"
			"mov %%rax, expected(%%rip)\n\t"
			"call *%%fs:(%0)\n"
			"1:\n\t"
			"lea 2f(%%rip), %%rax\n\t"
			"mov %%rax, expected(%%rip)\n\t"
			"call *%%fs:slot@tpoff\n"
			"2:\n\t"
			:
			: "r"(off)
			: "memory", "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "cc");
	}
	struct itimerval off0 = {{0, 0}, {0, 0}};
	setitimer(ITIMER_REAL, &off0, 0);
	if (calls != 2 * n || bad != 0) {
		printf("fscall storm: calls %ld of %ld, %ld with a wrong return address, %ld signals\n", calls, 2 * n, bad, ticks);
		return 1;
	}
	fprintf(stderr, "fscall storm: %ld signals\n", ticks);
	printf("fscall storm ok\n");
	return 0;
}
