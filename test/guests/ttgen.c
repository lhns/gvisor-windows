// Writes tt.S for texttable.c: 4 KiB of pseudo-random bytes (no 0x0f, 0x64 by
// accident) with a mov+syscall, an %fs load, a short %fs load and a bare syscall
// embedded, once in .text (where no FDE covers it) and once in .rodata.
#include <stdio.h>
#include <string.h>

static unsigned char t[4096];

static void put(int off, const unsigned char *b, int n) { memcpy(t + off, b, n); }

static void dump(const char *sec, const char *sym) {
	printf(".section %s\n.globl %s\n.balign 16\n%s:\n", sec, sym, sym);
	for (int i = 0; i < 4096; i += 16) {
		printf(".byte ");
		for (int j = 0; j < 16; j++) printf(j ? ",0x%02x" : "0x%02x", t[i + j]);
		printf("\n");
	}
}

int main(void) {
	unsigned s = 12345;
	for (int i = 0; i < 4096; i++) {
		s = s * 1103515245u + 12345u;
		unsigned char c = (s >> 16) & 255;
		t[i] = c == 0x0f ? 0x0e : c == 0x64 ? 0x65 : c;
	}
	put(512, (const unsigned char *)"\xb8\x3c\x00\x00\x00\x0f\x05", 7);
	put(1024, (const unsigned char *)"\x64\x8b\x00", 3);
	put(1536, (const unsigned char *)"\x64\x48\x8b\x04\x25\x28\x00\x00\x00", 9);
	put(2048, (const unsigned char *)"\x0f\x05", 2);
	put(2560, (const unsigned char *)"\xb8\x27\x00\x00\x00\x0f\x05", 7);
	dump(".text", "tt_text");
	dump(".rodata", "tt_ro");
	printf(".section .note.GNU-stack,\"\",@progbits\n");
	return 0;
}
