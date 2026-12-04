/* DynamoRIO spike: a CPU loop with calls and returns (indirect branches), timed by the caller. */
#include <stdio.h>
#include <stdlib.h>
static unsigned long __attribute__((noinline)) step(unsigned long x) { return x * 6364136223846793005UL + 1442695040888963407UL; }
int main(int argc, char **argv) {
	long n = argc > 1 ? atol(argv[1]) : 200000000;
	unsigned long x = 1;
	for (long i = 0; i < n; i++)
		x = step(x) ^ (x >> 7);
	printf("loop %lu\n", x & 0xffff);
	return 0;
}
