// AVX-512 as the guest sees it: "avx512 probe" prints CPUID leaf 7 and XCR0, "avx512 state"
// checks that zmm0, zmm16, zmm31 and the mask registers survive syscalls and signal handlers
// (docs/results/1w-speed-table.md). Without usable AVX-512 "state" prints a skip line and exits 0.
// The register work is raw asm in single blocks, so libc never runs in between and cannot
// touch the registers (glibc's EVEX string functions use ymm16 and up).
#include <cpuid.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>

static uint64_t xgetbv0(void) {
	unsigned a, d;
	__asm__ volatile("xgetbv" : "=a"(a), "=d"(d) : "c"(0));
	return ((uint64_t)d << 32) | a;
}

static int usable(void) {
	unsigned a, b, c, d;
	if (!__get_cpuid(1, &a, &b, &c, &d) || !(c & (1u << 27))) return 0; // OSXSAVE
	if ((xgetbv0() & 0xE6) != 0xE6) return 0;                           // SSE, AVX, opmask, zmm_hi256, hi16_zmm
	if (__get_cpuid_max(0, 0) < 7) return 0;
	__cpuid_count(7, 0, a, b, c, d);
	return (b >> 16) & 1;
}

static int probe(void) {
	unsigned a = 0, b = 0, c = 0, d = 0, xa = 0, xb = 0, xc = 0, xd = 0;
	unsigned max = __get_cpuid_max(0, 0);
	{
		unsigned r[12];
		__cpuid(0x80000002, r[0], r[1], r[2], r[3]);
		__cpuid(0x80000003, r[4], r[5], r[6], r[7]);
		__cpuid(0x80000004, r[8], r[9], r[10], r[11]);
		printf("cpu %.48s\n", (char *)r);
	}
	printf("cpuid max leaf %u\n", max);
	if (max >= 7) __cpuid_count(7, 0, a, b, c, d);
	printf("cpuid7 ebx=%#x ecx=%#x edx=%#x\n", b, c, d);
	printf("avx512f=%u dq=%u ifma=%u cd=%u bw=%u vl=%u vbmi=%u vnni=%u\n", (b >> 16) & 1, (b >> 17) & 1, (b >> 21) & 1,
	       (b >> 28) & 1, (b >> 30) & 1, (b >> 31) & 1, (c >> 1) & 1, (c >> 11) & 1);
	unsigned c1 = 0;
	__cpuid(1, a, b, c1, d);
	printf("osxsave=%u\n", (c1 >> 27) & 1);
	if (c1 & (1u << 27)) printf("xcr0=%#llx\n", (unsigned long long)xgetbv0());
	if (max >= 0xd) {
		__cpuid_count(0xd, 0, xa, xb, xc, xd);
		printf("cpuid d.0 eax(valid xcr0 bits)=%#x ebx(size enabled)=%u ecx(size all)=%u\n", xa, xb, xc);
	}
	printf("avx512 usable=%s\n", usable() ? "yes" : "no");
	return 0;
}

#define N 5
static volatile int sigflag;
static uint8_t pat[3][64], k[2];

// The handler overwrites every register the main flow loads; sigreturn has to restore them.
__attribute__((target("avx512f"))) static void handler(int sig) {
	uint64_t zero = 0x5a5a5a5a5a5a5a5aull;
	(void)sig;
	__asm__ volatile("vpbroadcastq %0, %%zmm0\n vpbroadcastq %0, %%zmm16\n vpbroadcastq %0, %%zmm31\n"
	                 "movl $0x3333, %%eax\n kmovw %%eax, %%k1\n kmovw %%eax, %%k7\n"
	                 :
	                 : "r"(zero)
	                 : "rax", "zmm0", "zmm16", "zmm31", "k1", "k7");
	sigflag = 1;
}

// mode 0: eight raw getpid syscalls; 1: a raw kill(getpid(), SIGUSR1); 2: spin until the timer signal.
__attribute__((target("avx512f"))) static void run(int mode, uint8_t out[3][64], uint16_t outk[2]) {
	uint16_t k1 = 0xA5C3, k7 = 0x0F81;
	uint32_t ko1, ko7;
	__asm__ volatile(
	    "vmovdqu64 (%[p0]), %%zmm0\n vmovdqu64 (%[p1]), %%zmm16\n vmovdqu64 (%[p2]), %%zmm31\n"
	    "kmovw %[k1], %%k1\n kmovw %[k7], %%k7\n"
	    "cmpl $0, %[mode]\n jne 2f\n"
	    "movl $8, %%r8d\n1: movl $39, %%eax\n syscall\n decl %%r8d\n jnz 1b\n jmp 9f\n"
	    "2: cmpl $1, %[mode]\n jne 3f\n"
	    "movl $39, %%eax\n syscall\n movq %%rax, %%rdi\n movl $10, %%esi\n movl $62, %%eax\n syscall\n jmp 9f\n"
	    "3: cmpl $0, %[flag]\n je 3b\n"
	    "9:\n"
	    "vmovdqu64 %%zmm0, (%[o0])\n vmovdqu64 %%zmm16, (%[o1])\n vmovdqu64 %%zmm31, (%[o2])\n"
	    "kmovw %%k1, %[ko1]\n kmovw %%k7, %[ko7]\n"
	    : [ko1] "=&r"(ko1), [ko7] "=&r"(ko7)
	    : [p0] "r"(pat[0]), [p1] "r"(pat[1]), [p2] "r"(pat[2]), [k1] "r"((uint32_t)k1), [k7] "r"((uint32_t)k7), [mode] "m"(mode),
	      [flag] "m"(sigflag), [o0] "r"(out[0]), [o1] "r"(out[1]), [o2] "r"(out[2])
	    : "rax", "rcx", "rdx", "rdi", "rsi", "r8", "r11", "zmm0", "zmm16", "zmm31", "k1", "k7", "memory", "cc");
	outk[0] = (uint16_t)ko1;
	outk[1] = (uint16_t)ko7;
}

static int state(void) {
	if (!usable()) {
		printf("avx512 state: skip (no usable AVX-512)\n");
		return 0;
	}
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = handler;
	sigaction(SIGUSR1, &sa, 0);
	sigaction(SIGALRM, &sa, 0);
	const char *names[] = {"syscalls", "signal raised in a syscall", "timer signal"};
	int bad = 0;
	for (int mode = 0; mode < 3; mode++) {
		for (int i = 0; i < N * (mode == 2 ? 4 : 20); i++) {
			for (int r = 0; r < 3; r++)
				for (int j = 0; j < 64; j++) pat[r][j] = (uint8_t)(i * 7 + r * 31 + j * 3 + 1);
			uint8_t out[3][64];
			uint16_t ok[2];
			sigflag = 0;
			if (mode == 2) {
				struct itimerval it = {{0, 0}, {0, 2000 + 300 * (i % 7)}};
				setitimer(ITIMER_REAL, &it, 0);
			}
			run(mode, out, ok);
			if (mode != 0 && !sigflag) { printf("FAIL %s: handler did not run\n", names[mode]); bad++; break; }
			if (memcmp(out, pat, sizeof pat) || ok[0] != 0xA5C3 || ok[1] != 0x0F81) {
				printf("FAIL %s round %d: zmm0 %s, zmm16 %s, zmm31 %s, k1 %#x, k7 %#x\n", names[mode], i,
				       memcmp(out[0], pat[0], 64) ? "lost" : "ok", memcmp(out[1], pat[1], 64) ? "lost" : "ok",
				       memcmp(out[2], pat[2], 64) ? "lost" : "ok", ok[0], ok[1]);
				bad++;
				break;
			}
		}
	}
	printf(bad ? "avx512 state FAIL\n" : "avx512 state ok\n");
	return bad != 0;
}

int main(int argc, char **argv) {
	if (argc > 1 && !strcmp(argv[1], "state")) return state();
	return probe();
}
