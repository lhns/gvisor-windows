/*
 * DynamoRIO spike (results 3w): what a guest sees after arch_prctl(ARCH_SET_GS), as
 * DynamoRIO's x86-64 TLS init does. On Linux %gs:0x30 then reads buf[6]; in a winstub
 * stub %gs stays the Windows TEB (only the %fs base is applied), so it reads the TEB.
 */
#include <asm/prctl.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

static unsigned long buf[512];

int main(void) {
	for (int i = 0; i < 512; i++)
		buf[i] = 0x1111000000000000UL + i;
	long r = syscall(SYS_arch_prctl, ARCH_SET_GS, (unsigned long)buf);
	unsigned long got = 0;
	long r2 = syscall(SYS_arch_prctl, ARCH_GET_GS, &got);
	unsigned long v0, v30;
	unsigned short sel;
	__asm__ volatile("mov %%gs:0, %0" : "=r"(v0));
	__asm__ volatile("mov %%gs:0x30, %0" : "=r"(v30));
	__asm__ volatile("mov %%gs, %0" : "=r"(sel));
	printf("set_gs=%ld get_gs=%ld base_ok=%d sel=%#x gs:0=%#lx gs:0x30=%#lx want %#lx %#lx\n", r, r2,
	       got == (unsigned long)buf, sel, v0, v30, buf[0], buf[6]);
	int ok = v0 == buf[0] && v30 == buf[6];
	printf("gsprobe %s\n", ok ? "ok" : "MISMATCH: gs base not applied");
	return ok ? 0 : 1;
}
