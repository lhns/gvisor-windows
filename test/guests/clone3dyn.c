// pthread_create and join in a dynamic glibc program: glibc 2.34+ starts the thread
// with clone3, whose child runs a syscall outside the CFI of its function.
#include <pthread.h>
#include <stdio.h>

static void *thread(void *arg) { return (char *)arg + 1; }

int main(void) {
	int bad = 0;
	for (long i = 0; i < 50; i++) {
		pthread_t t;
		void *r;
		if (pthread_create(&t, NULL, thread, (void *)i) || pthread_join(t, &r) || r != (void *)(i + 1)) bad++;
	}
	if (bad) printf("clone3dyn: %d of 50 threads failed\n", bad);
	else puts("clone3dyn ok");
	return bad != 0;
}
