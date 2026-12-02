// A table of bytes in .text that no FDE covers, with the bytes of a syscall and of
// %fs loads in it (tt.S, from ttgen.c), and the same bytes in .rodata: the process
// must see the same bytes in both (the platform patches syscall and %fs
// instructions in the code it maps, but not in a table).
#include <stdio.h>

extern const unsigned char tt_text[4096], tt_ro[4096];

int main(void) {
	int n = 0;
	for (int i = 0; i < 4096; i++) n += tt_text[i] != tt_ro[i];
	if (n == 0) puts("texttable same");
	else printf("texttable differ %d\n", n);
	return n != 0;
}
