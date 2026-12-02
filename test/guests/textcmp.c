// textcmp compares the bytes of libcrypto as the process sees them in memory with
// the file, in the ranges of its .text that no FDE covers (the tables OpenSSL keeps
// there; fdegaps.py lists them). The platform must not patch any of them (results 3n).
// Usage: textcmp LIBCRYPTO GAPS, GAPS lines "vaddr_lo vaddr_hi file_offset" in hex.
#define _GNU_SOURCE
#include <fcntl.h>
#include <link.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static unsigned long base;

static int find(struct dl_phdr_info *i, size_t size, void *data) {
	if (strstr(i->dlpi_name, "libcrypto")) base = i->dlpi_addr;
	return 0;
}

int main(int argc, char **argv) {
	if (argc != 3 || OpenSSL_version_num() == 0) return 2;
	dl_iterate_phdr(find, 0);
	int fd = open(argv[1], O_RDONLY);
	FILE *g = fopen(argv[2], "r");
	if (!base || fd < 0 || !g) {
		puts("textcmp: setup failed");
		return 2;
	}
	unsigned long lo, hi, off;
	long n = 0, bad = 0;
	while (fscanf(g, "%lx %lx %lx", &lo, &hi, &off) == 3) {
		size_t len = hi - lo;
		unsigned char *b = malloc(len);
		const unsigned char *m = (const unsigned char *)(base + lo);
		if (pread(fd, b, len, off) != (ssize_t)len) return 2;
		for (size_t k = 0; k < len; k++) {
			if (m[k] != b[k] && bad++ < 20)
				fprintf(stderr, "textcmp: %#lx is %02x, the file has %02x\n", lo + k, m[k], b[k]);
		}
		n += len;
		free(b);
	}
	printf("%ld bytes, %ld differ\n", n, bad);
	return bad != 0;
}
