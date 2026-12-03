// A static musl program with C++ in it (built in Alpine): the C++ runtime has FDEs,
// musl's own code (its syscall stubs, clone, __errno_location) has none. The
// platform must patch the syscall and %fs instructions of the musl part as well:
// exceptions, a thread, and a loop of errno writes (an %fs access in
// __errno_location each) that is slow if each one is a debugger event.
#include <errno.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <iostream>
#include <map>
#include <stdexcept>
#include <string>

static thread_local long tl;
static volatile long sink;

static void *thread(void *arg) {
	tl = (long)arg;
	return (void *)(tl + syscall(SYS_getpid) * 0 + 1);
}

int main() {
	std::map<std::string, int> m{{"a", 1}, {"b", 2}};
	try {
		throw std::runtime_error("boom");
	} catch (const std::exception &e) {
		std::cout << "muslcxx caught " << e.what() << " " << m.size() << std::endl;
	}
	long bad = 0;
	for (long i = 0; i < 20; i++) {
		pthread_t t;
		void *r;
		if (pthread_create(&t, 0, thread, (void *)i) || pthread_join(t, &r) || r != (void *)(i + 1)) bad++;
	}
	struct timespec a, b;
	clock_gettime(CLOCK_MONOTONIC, &a);
	for (long i = 0; i < 1000000; i++) {
		errno = (int)i;
		tl += errno & 1;
	}
	sink = tl;
	clock_gettime(CLOCK_MONOTONIC, &b);
	std::cerr << "muslcxx loop " << ((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000) << " ms" << std::endl;
	if (bad || getpid() <= 0) {
		std::cout << "muslcxx failed " << bad << std::endl;
		return 1;
	}
	std::cout << "muslcxx ok" << std::endl;
	return 0;
}
