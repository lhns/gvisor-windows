#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef long (*fn)(long, long);

static unsigned char *page(int prot) {
	return mmap(0, 4096, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

int main(void) {
	long pid = getpid();
	/* mov $39,%eax; syscall; ret   (getpid) */
	unsigned char getpid_code[] = {0xb8, 0x27, 0, 0, 0, 0x0f, 0x05, 0xc3};
	/* mov $1,%eax; ret   and   mov $2,%eax; ret */
	unsigned char ret1_code[] = {0xb8, 1, 0, 0, 0, 0xc3};
	unsigned char ret2_code[] = {0xb8, 2, 0, 0, 0, 0xc3};

	/* 1: write code into an RW page, then make it executable */
	unsigned char *p = page(PROT_READ | PROT_WRITE);
	memcpy(p, getpid_code, sizeof getpid_code);
	mprotect(p, 4096, PROT_READ | PROT_EXEC);
	if (((fn)p)(0, 0) == pid) puts("jit1 ok"); else puts("jit1 FAIL");

	/* 2: run code in an RWX page, then overwrite it and run it again. RWX memory runs
	 * unpatched (ADR 0030): a syscall there is not supported, so this code has none. */
	unsigned char *q = page(PROT_READ | PROT_WRITE | PROT_EXEC);
	memcpy(q, ret1_code, sizeof ret1_code);
	long r1 = ((fn)q)(0, 0);
	memcpy(q, ret2_code, sizeof ret2_code);
	long r2 = ((fn)q)(0, 0);
	if (r1 == 1 && r2 == 2) puts("jit2 ok"); else puts("jit2 FAIL");
	return 0;
}
