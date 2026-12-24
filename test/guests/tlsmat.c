/* TLS descriptors resolved dynamically, after a lost %fs base (ADR 0076).
 * tlsmat patched: four threads created after the dlopen read and write the
 * library's TLS (patched text: the %fs accesses must be rewritten or fault); the
 * offset must be a dynamic one. tlsmat anon: the same access, `mov %fs:(%rdi)`,
 * copied into anonymous executable memory, with its bare operand (the offset)
 * mapped to a sentinel page: silent with a zero base unless the census traps it. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#ifndef LIBPATH
#define LIBPATH "/lib/tlsmat/libtlsdyn.so"
#endif

static long (*get)(void);
static void (*set)(long);
static long *(*addr)(void);
static long wrong, offs[4];

static void *worker(void *arg) {
	long id = (long)arg;
	for (long i = 0; i < 100000; i++) {
		long v = i * 8 + id;
		set(v);
		if (get() != v || *addr() != v) __atomic_add_fetch(&wrong, 1, __ATOMIC_RELAXED);
	}
	offs[id] = (long)((char *)addr() - (char *)__builtin_thread_pointer());
	return 0;
}

static int patched(void) {
	pthread_t t[4];
	for (long i = 0; i < 4; i++) pthread_create(&t[i], 0, worker, (void *)i);
	for (int i = 0; i < 4; i++) pthread_join(t[i], 0);
	int dyn = 1;
	for (int i = 0; i < 4; i++)
		if (offs[i] > -(1L << 20) && offs[i] < 0) dyn = 0; /* within the static TLS below tp */
	printf("tlsmat patched %s %s\n", wrong ? "wrong" : "ok", dyn ? "dynamic" : "static");
	if (wrong) fprintf(stderr, "tlsmat: %ld wrong accesses\n", wrong);
	return wrong || !dyn;
}

static void *anon_thread(void *arg) {
	(void)arg;
	static const unsigned char rd[] = {0x64, 0x48, 0x8b, 0x07, 0xc3}; /* mov %fs:(%rdi),%rax; ret */
	static const unsigned char wr[] = {0x64, 0x48, 0x89, 0x37, 0xc3}; /* mov %rsi,%fs:(%rdi); ret */
	unsigned char *code = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	memcpy(code, rd, sizeof rd);
	memcpy(code + 64, wr, sizeof wr);
	mprotect(code, 4096, PROT_READ | PROT_EXEC);
	long (*fsread)(long) = (long (*)(long))code;
	void (*fswrite)(long, long) = (void (*)(long, long))(code + 64);
	uintptr_t tp = (uintptr_t)__builtin_thread_pointer();
	/* A block above tp whose offset, as a plain address, is mapped: the sentinel page. */
	static const long ls[] = {0x10000000, 0x40000000, 0x100000000L, 0x400000000L, 0x1000000000L, 0x4000000000L};
	for (unsigned k = 0; k < sizeof ls / sizeof ls[0]; k++) {
		long off = ls[k] + (long)(tp & 0xff8);
		uintptr_t blk = tp + off;
		void *s = mmap((void *)(uintptr_t)(off & ~0xfffL), 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
		if (s == MAP_FAILED) continue;
		if (s != (void *)(uintptr_t)(off & ~0xfffL)) { munmap(s, 8192); continue; } /* (a kernel without MAP_FIXED_NOREPLACE: a hint) */
		void *b = mmap((void *)(blk & ~0xfffUL), 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
		if (b != MAP_FAILED && b != (void *)(blk & ~0xfffUL)) { munmap(b, 8192); b = MAP_FAILED; }
		if (b == MAP_FAILED) { munmap(s, 8192); continue; }
		volatile long *good = (long *)blk, *sentinel = (long *)off;
		long bad = 0;
		for (long i = 1; i <= 10000; i++) {
			*sentinel = -1;
			fswrite(off, i);
			if (*good != i || *sentinel != -1 || fsread(off) != i) bad++;
		}
		printf("tlsmat anon %s\n", bad ? "wrong" : "ok");
		if (bad) fprintf(stderr, "tlsmat anon: %ld of 10000 wrong (offset %#lx)\n", bad, off);
		return (void *)(bad ? 3L : 0L);
	}
	printf("tlsmat anon unarranged\n");
	return (void *)4L;
}

int main(int argc, char **argv) {
	void *h = dlopen(LIBPATH, RTLD_NOW);
	if (!h) { printf("dlopen failed: %s\n", dlerror()); return 1; }
	get = dlsym(h, "tls_get"), set = dlsym(h, "tls_set"), addr = dlsym(h, "tls_addr");
	if (!get || !set || !addr) { printf("dlsym failed\n"); return 2; }
	if (argc > 1 && !strcmp(argv[1], "anon")) {
		pthread_t t;
		void *r;
		pthread_create(&t, 0, anon_thread, 0);
		pthread_join(t, &r);
		return (int)(long)r;
	}
	return patched();
}
