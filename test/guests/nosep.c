/*
 * Data in an executable segment must not be patched (docs/results/2w): built with
 * -Wl,-z,noseparate-code, the executable and libnosep.so (-DNOSEP_LIB) keep
 * .dynstr, .rodata and the rest in their R E segment. Each holds a read-only blob
 * of byte patterns the text scan patches when it takes them for code (a syscall
 * after mov $nr,%eax; %fs loads; "fread\0strcmp", the libjli.so string table that
 * broke Java) and compares it with a writable copy of the same bytes.
 */
#include <stdio.h>
#include <string.h>

#define NOP16 "\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90"
#define SYS "\xb8\x27\x00\x00\x00\x0f\x05" /* mov $39,%eax; syscall */
#define FS "\x64\x48\x8b\x04\x25\x28\x00\x00\x00" /* mov %fs:0x28,%rax */
#define BLOB NOP16 NOP16 SYS SYS SYS SYS FS FS FS FS NOP16 "fread\0strcmp\0" "d\0sd\0" SYS FS NOP16

#ifdef NOSEP_LIB
#define CHECK nosep_lib_check
#define REF nosep_lib_ref
#else
#define CHECK nosep_exe_check
#define REF nosep_exe_ref
#endif

static const char blob[] = BLOB;
char REF[] = BLOB; /* (.data: never scanned) */

int CHECK(const char *who) {
	const char *volatile p = blob;
	for (size_t i = 0; i < sizeof(blob); i++) {
		if (p[i] != REF[i]) {
			printf("%s: byte %zu of the blob is %02x, not %02x\n", who, i, p[i] & 0xff, REF[i] & 0xff);
			return 1;
		}
	}
	return 0;
}

#ifndef NOSEP_LIB
int nosep_lib_check(const char *who);

int main(void) {
	int bad = nosep_exe_check("exe") + nosep_lib_check("lib");
	if (bad == 0)
		printf("nosep ok\n");
	return bad;
}
#endif
