/*
 * Writable and executable memory is run unpatched (ADR 0030, results 2x): a JIT such
 * as HotSpot keeps data (code blob headers, relocations, debug info) next to its code
 * and reads it back, so a patched byte there is a corrupted structure.
 *
 *   jitdata      an RWX page holds a function and, after it, a blob of patterns the
 *                text scan patches (syscalls, %fs loads); after the function ran, the
 *                blob must be unchanged. Then %fs loads run from an RWX page (at 0x28,
 *                at 0 and at a negative static TLS offset) and must give what the same
 *                loads in the binary's own text give.
 *   jitdata rx   the same blob in anonymous memory written and then made read-execute
 *                with mprotect: that memory is still scanned as text (ADR 0047: jit.c's
 *                jit1 runs a syscall from such memory); prints whether the blob changed.
 *                A known failure (the page that runs code is patched whole).
 *   jitdata rxpage  the same on two pages: the function on page 0, the blob on page 1,
 *                both made read-execute. Anonymous memory is patched one page at a time,
 *                when the page is first run (ADR 0047): page 1 never runs and keeps its bytes.
 */
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#define NOP16 "\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90"
#define SYS "\xb8\x27\x00\x00\x00\x0f\x05" /* mov $39,%eax; syscall */
#define FS "\x64\x48\x8b\x04\x25\x28\x00\x00\x00" /* mov %fs:0x28,%rax */
#define BLOB NOP16 NOP16 SYS SYS SYS SYS FS FS FS FS NOP16 SYS FS NOP16 "\xc3"

static const char blob[] = BLOB;
static __thread long tlsvar = 0x1234567;

typedef long (*fn)(void);

/* Copies a function that returns at once and the blob after it into p, runs the
 * function and compares the blob. */
static int run_blob(unsigned char *p, int mprotect_rx, const char *who) {
	p[0] = 0xc3; /* ret */
	memcpy(p + 64, blob, sizeof blob);
	if (mprotect_rx && mprotect(p, 4096, PROT_READ | PROT_EXEC) != 0) {
		printf("%s: mprotect failed\n", who);
		return 1;
	}
	((fn)p)();
	const unsigned char *volatile q = p + 64;
	for (size_t i = 0; i < sizeof blob; i++) {
		if (q[i] != (unsigned char)blob[i]) {
			printf("%s: byte %zu of the blob is %02x, not %02x\n", who, i, q[i], blob[i] & 0xff);
			return 1;
		}
	}
	return 0;
}

static unsigned char *page(int prot) {
	unsigned char *p = mmap(0, 4096, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	return p == MAP_FAILED ? 0 : p;
}

/* %fs loads run from an RWX page. */
static int run_fs(void) {
	unsigned char *p = page(PROT_READ | PROT_WRITE | PROT_EXEC);
	long tp, guard;
	__asm__ volatile("mov %%fs:0, %0" : "=r"(tp));
	__asm__ volatile("mov %%fs:0x28, %0" : "=r"(guard));
	int bad = 0;
	/* mov %fs:0x28,%rax; ret */
	static const unsigned char c28[] = {0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, 0xc3};
	memcpy(p, c28, sizeof c28);
	if (((fn)p)() != guard) {
		printf("fs: %%fs:0x28 from an rwx page differs\n");
		bad = 1;
	}
	/* mov %fs:0,%rax; ret (at another place: the page is written again) */
	static const unsigned char c0[] = {0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, 0xc3};
	memcpy(p + 32, c0, sizeof c0);
	if (((fn)(p + 32))() != tp) {
		printf("fs: %%fs:0 from an rwx page differs\n");
		bad = 1;
	}
	/* mov %fs:off,%rax; ret with off the (negative) offset of tlsvar from the thread pointer */
	int off = (int)((char *)&tlsvar - (char *)tp);
	unsigned char cv[] = {0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, 0xc3};
	memcpy(cv + 5, &off, 4);
	memcpy(p + 64, cv, sizeof cv);
	if (off >= 0 || ((fn)(p + 64))() != tlsvar) {
		printf("fs: tls variable at %%fs:%d from an rwx page differs\n", off);
		bad = 1;
	}
	return bad;
}

/* The function on page 0, the blob on page 1, both pages made read-execute. */
static int run_rxpage(void) {
	unsigned char *p = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED)
		return 1;
	p[0] = 0xc3; /* ret */
	memcpy(p + 4096, blob, sizeof blob);
	if (mprotect(p, 8192, PROT_READ | PROT_EXEC) != 0) {
		printf("rxpage: mprotect failed\n");
		return 1;
	}
	((fn)p)();
	const unsigned char *volatile q = p + 4096;
	for (size_t i = 0; i < sizeof blob; i++) {
		if (q[i] != (unsigned char)blob[i]) {
			printf("rxpage: byte %zu of the blob is %02x, not %02x\n", i, q[i], blob[i] & 0xff);
			return 1;
		}
	}
	printf("jitdata rxpage ok\n");
	return 0;
}

int main(int argc, char **argv) {
	if (argc > 1 && strcmp(argv[1], "rxpage") == 0)
		return run_rxpage();
	if (argc > 1 && strcmp(argv[1], "rx") == 0) {
		unsigned char *p = page(PROT_READ | PROT_WRITE);
		if (p && run_blob(p, 1, "rx") == 0)
			printf("jitdata rx ok\n");
		return 0;
	}
	unsigned char *p = page(PROT_READ | PROT_WRITE | PROT_EXEC);
	int bad = !p || run_blob(p, 0, "rwx");
	bad |= run_fs();
	if (!bad)
		printf("jitdata ok\n");
	return bad;
}
