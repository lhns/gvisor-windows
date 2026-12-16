// A traced thread-group leader that exits before its other threads, its tracer
// being its parent (ClickHouse: PTRACE_TRACEME, then exit; conmon waits;
// node runsc-container-running-after-exit). The parent must reap it once the
// last thread has exited: by a blocking waitpid, and by waitpid(WNOHANG) after
// each SIGCHLD (conmon's way). Each case runs traced and, as a control, untraced.
// Prints "tracedexit ok" or the first failing case; exit 0 on success.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void *worker(void *arg) {
	usleep(200000 + 10000 * (long)arg); // outlive the leader
	if ((long)arg == 0)
		syscall(SYS_exit_group, 7); // the last thread ends the group with its code
	for (;;)
		pause();
}

static void child(int traced) {
	if (traced && ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) {
		printf("PTRACE_TRACEME: %s\n", strerror(errno));
		_exit(99);
	}
	for (long i = 0; i < 8; i++) {
		pthread_t t;
		pthread_create(&t, NULL, worker, (void *)i);
	}
	syscall(SYS_exit, 0); // the leader alone: a zombie while its threads run
}

// reaped reports whether pid was reaped with exit code 7 within 5 s.
static int reaped(pid_t pid, int bysignal) {
	int st = 0;
	if (!bysignal) {
		alarm(5);
		pid_t r = waitpid(pid, &st, __WALL);
		alarm(0);
		if (r != pid) {
			printf("blocking waitpid: %d (%s)\n", r, r < 0 ? strerror(errno) : "");
			return 0;
		}
	} else {
		sigset_t s;
		sigemptyset(&s);
		sigaddset(&s, SIGCHLD);
		struct timespec end, now, left;
		clock_gettime(CLOCK_MONOTONIC, &end);
		end.tv_sec += 5;
		for (;;) {
			pid_t r = waitpid(pid, &st, WNOHANG | __WALL);
			if (r == pid)
				break;
			clock_gettime(CLOCK_MONOTONIC, &now);
			long ns = (end.tv_sec - now.tv_sec) * 1000000000L + (end.tv_nsec - now.tv_nsec);
			if (ns <= 0) {
				printf("no reap after SIGCHLDs within 5 s\n");
				return 0;
			}
			left.tv_sec = ns / 1000000000L;
			left.tv_nsec = ns % 1000000000L;
			// The next SIGCHLD: without one the parent (conmon) never looks again.
			if (sigtimedwait(&s, NULL, &left) < 0) {
				printf("no SIGCHLD that lets the parent reap it within 5 s\n");
				return 0;
			}
		}
	}
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 7) {
		printf("status %#x, want exit 7\n", st);
		return 0;
	}
	return 1;
}

static void onalarm(int sig) { (void)sig; }

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = onalarm; // (no SA_RESTART: the alarm interrupts waitpid)
	sigaction(SIGALRM, &sa, NULL);
	sigset_t s;
	sigemptyset(&s);
	sigaddset(&s, SIGCHLD);
	sigprocmask(SIG_BLOCK, &s, NULL); // SIGCHLD is taken by sigtimedwait
	int bad = 0;
	for (int round = 0; round < 3; round++)
		for (int traced = 0; traced < 2; traced++)
			for (int bysignal = 0; bysignal < 2; bysignal++) {
				pid_t pid = fork();
				if (pid == 0) {
					child(traced);
					_exit(98);
				}
				if (!reaped(pid, bysignal)) {
					printf("tracedexit FAIL: round %d, %s, %s\n", round, traced ? "traced by the parent" : "untraced",
					       bysignal ? "waitpid(WNOHANG) after SIGCHLD" : "blocking waitpid");
					kill(pid, SIGKILL);
					waitpid(pid, NULL, __WALL);
					bad = 1;
				}
			}
	if (bad)
		return 1;
	printf("tracedexit ok\n");
	return 0;
}
