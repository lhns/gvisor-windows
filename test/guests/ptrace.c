// ptrace inside the sandbox: what gdb and strace rely on (node engine-win-ptrace).
// The child traces itself to the parent and runs a patched syscall site (tgt), plain
// code (plain) and an %fs instruction (fsfn); the parent reads its text, sets int3
// breakpoints on each, single-steps them and counts syscall stops. Prints
// "ptrace ok" or the first check that failed.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

// tgt: getpid as `mov $39,%eax; syscall` (a site the platform patches).
// plain: no site. fsfn: an %fs load (a site in the rewrite modes). fsreg: an %fs
// load through a register (a veneer site in native mode too, ADR 0058).
long tgt(void);
long plain(void);
long fsfn(void);
long fsreg(void);
asm(".text\n"
    ".globl tgt\n.type tgt,@function\ntgt:\n.cfi_startproc\n"
    "  mov $39,%eax\n  syscall\n  ret\n.cfi_endproc\n.size tgt,.-tgt\n"
    ".globl plain\n.type plain,@function\nplain:\n.cfi_startproc\n"
    "  mov $1,%eax\n  add $2,%eax\n  add $3,%eax\n  ret\n.cfi_endproc\n.size plain,.-plain\n"
    ".globl fsfn\n.type fsfn,@function\nfsfn:\n.cfi_startproc\n"
    "  mov %fs:0,%rax\n  ret\n.cfi_endproc\n.size fsfn,.-fsfn\n"
    ".globl fsreg\n.type fsreg,@function\nfsreg:\n.cfi_startproc\n"
    "  xor %ecx,%ecx\n  mov %fs:(%rcx),%rax\n  nop\n  nop\n  nop\n  ret\n.cfi_endproc\n.size fsreg,.-fsreg\n");

static pid_t pid;

static void fail(const char *what, long a, long b) {
	printf("ptrace FAIL: %s (%#lx, %#lx)\n", what, a, b);
	fflush(stdout);
	kill(pid, SIGKILL);
	exit(1);
}

static int waitstop(int want) {
	int st = 0;
	if (waitpid(pid, &st, 0) != pid)
		fail("waitpid", errno, 0);
	if (want && (!WIFSTOPPED(st) || WSTOPSIG(st) != want))
		fail("stop signal", st, want);
	return st;
}

static struct user_regs_struct regs(void) {
	struct user_regs_struct r;
	if (ptrace(PTRACE_GETREGS, pid, 0, &r))
		fail("GETREGS", errno, 0);
	return r;
}

static long peek(uintptr_t a) {
	errno = 0;
	long w = ptrace(PTRACE_PEEKTEXT, pid, a, 0);
	if (errno)
		fail("PEEKTEXT", errno, a);
	return w;
}

static void poke(uintptr_t a, long w) {
	if (ptrace(PTRACE_POKETEXT, pid, a, w))
		fail("POKETEXT", errno, a);
}

static void setrip(uint64_t rip) {
	struct user_regs_struct r = regs();
	r.rip = rip;
	if (ptrace(PTRACE_SETREGS, pid, 0, &r))
		fail("SETREGS", errno, 0);
}

static void step(void) {
	if (ptrace(PTRACE_SINGLESTEP, pid, 0, 0))
		fail("SINGLESTEP", errno, 0);
	waitstop(SIGTRAP);
}

// bpt runs the child to an int3 at a, checks the stop (rip after the int3, as Linux
// reports it), puts the original word back and moves rip to a.
static void bpt(const char *what, uintptr_t a) {
	long w = peek(a);
	poke(a, (w & ~0xFFL) | 0xCC);
	if ((peek(a) & 0xFF) != 0xCC)
		fail("PEEKTEXT does not show the int3", peek(a), a);
	if (ptrace(PTRACE_CONT, pid, 0, 0))
		fail("CONT", errno, 0);
	waitstop(SIGTRAP);
	struct user_regs_struct r = regs();
	if (r.rip != a + 1) {
		printf("ptrace: breakpoint %s at %#lx: rip %#llx\n", what, (long)a, r.rip);
		fail("breakpoint rip", r.rip, a + 1);
	}
	poke(a, w);
	setrip(a);
}

static void child(void) {
	if (ptrace(PTRACE_TRACEME, 0, 0, 0)) {
		printf("ptrace FAIL: TRACEME errno %d\n", errno);
		fflush(stdout);
		_exit(10);
	}
	raise(SIGSTOP);
	if (tgt() != getpid())
		_exit(11);
	if (plain() != 6)
		_exit(12);
	long fs = fsfn();
	(void)fs;
	if (fsreg() != fsfn())
		_exit(13);
	for (int i = 0; i < 3; i++)
		tgt();
	_exit(0);
}

// forkcase: the tracee forks with a breakpoint set in tgt; the tracer takes the new
// child (PTRACE_O_TRACEFORK), puts the original byte back in it and lets it go, as
// gdb does with a fork child it does not follow. The child runs tgt's syscall.
static void forkcase(void) {
	pid = fork();
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, 0, 0))
			_exit(10);
		raise(SIGSTOP);
		pid_t c = fork();
		if (c == 0)
			_exit(tgt() == getpid() ? 0 : 21);
		int cst = 0;
		waitpid(c, &cst, 0);
		_exit(WIFEXITED(cst) ? WEXITSTATUS(cst) : 30 + WTERMSIG(cst));
	}
	waitstop(SIGSTOP);
	if (ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEFORK))
		fail("SETOPTIONS", errno, 0);
	uintptr_t a = (uintptr_t)tgt;
	long w = peek(a);
	poke(a, (w & ~0xFFL) | 0xCC);
	if (ptrace(PTRACE_CONT, pid, 0, 0))
		fail("CONT", errno, 0);
	int st = waitstop(SIGTRAP);
	if (st >> 8 != (SIGTRAP | (PTRACE_EVENT_FORK << 8)))
		fail("fork event", st, 0);
	unsigned long c = 0;
	if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &c))
		fail("GETEVENTMSG", errno, 0);
	int cst = 0;
	if (waitpid((pid_t)c, &cst, __WALL) != (pid_t)c || !WIFSTOPPED(cst))
		fail("fork child stop", cst, c);
	if (ptrace(PTRACE_POKETEXT, (pid_t)c, a, w))
		fail("POKETEXT in the fork child", errno, c);
	if (ptrace(PTRACE_DETACH, (pid_t)c, 0, 0))
		fail("DETACH the fork child", errno, c);
	poke(a, w);
	int sig = 0;
	for (;;) { // (the child's exit stops the tracee with SIGCHLD: passed on)
		if (ptrace(PTRACE_CONT, pid, 0, sig))
			fail("CONT", errno, 0);
		st = waitstop(0);
		if (!WIFSTOPPED(st))
			break;
		sig = WSTOPSIG(st);
	}
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
		fail("fork child status (through its parent)", st, 0);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	alarm(100);
	pid = fork();
	if (pid == 0)
		child();
	int st = waitstop(0);
	if (WIFEXITED(st))
		fail("child exited before its stop", WEXITSTATUS(st), 0);
	if (!WIFSTOPPED(st) || WSTOPSIG(st) != SIGSTOP)
		fail("first stop", st, 0);

	// The tracer reads the program's own bytes, not the platform's patches.
	static const unsigned char want[] = {0xB8, 39, 0, 0, 0, 0x0F, 0x05, 0xC3};
	long w = peek((uintptr_t)tgt);
	if (memcmp(&w, want, 8))
		fail("PEEKTEXT of tgt", w, *(long *)want);

	// What gdb reads at every stop.
	struct user_fpregs_struct fp;
	if (ptrace(PTRACE_GETFPREGS, pid, 0, &fp))
		fail("GETFPREGS", errno, 0);
	errno = 0;
	ptrace(PTRACE_PEEKUSER, pid, offsetof(struct user, u_debugreg) + 7 * 8, 0);
	if (errno)
		fail("PEEKUSER dr7", errno, 0);

	// A breakpoint on the first instruction of the syscall site, then steps to its
	// return: Linux stops after the mov (tgt+5); a platform that runs the patched
	// window in one step stops after the syscall (tgt+7).
	uintptr_t a = (uintptr_t)tgt;
	bpt("tgt", a);
	step();
	struct user_regs_struct r = regs();
	if (r.rip == a + 5)
		step(), r = regs();
	if (r.rip != a + 7)
		fail("step over the syscall site", r.rip, a + 7);
	if ((long)r.rax != pid)
		fail("getpid result after the step", r.rax, pid);

	// Plain code: exact single steps.
	a = (uintptr_t)plain;
	bpt("plain+5", a + 5);
	if (regs().rax != 1)
		fail("rax at plain+5", regs().rax, 1);
	step();
	r = regs();
	if (r.rip != a + 8 || r.rax != 3)
		fail("step 1 in plain", r.rip, r.rax);
	step();
	r = regs();
	if (r.rip != a + 11 || r.rax != 6)
		fail("step 2 in plain", r.rip, r.rax);

	// An %fs load: a step runs it whole and lands after it with the TCB pointer.
	a = (uintptr_t)fsfn;
	bpt("fsfn", a);
	step();
	r = regs();
	if (r.rip != a + 9)
		fail("step over the %fs load", r.rip, a + 9);
	if (r.rax != r.fs_base)
		fail("%fs:0 after the step", r.rax, r.fs_base);

	// An %fs load through a register, a veneer site in every mode: a step lands after
	// it (Linux: on the first nop) with the TCB pointer.
	a = (uintptr_t)fsreg + 2;
	bpt("fsreg+2", a);
	step();
	r = regs();
	if (r.rip < a + 4 || r.rip > a + 7)
		fail("step over the %fs load through a register", r.rip, a + 4);
	if (r.rax != r.fs_base)
		fail("%fs:(%rcx) after the step", r.rax, r.fs_base);

	// A breakpoint on the syscall instruction itself (inside the patched window),
	// then a step over it.
	a = (uintptr_t)tgt + 5;
	bpt("tgt+5", a);
	step();
	r = regs();
	if (r.rip != a + 2 || (long)r.rax != pid)
		fail("step over the syscall instruction", r.rip, r.rax);

	// Syscall stops (strace): entry and exit of each getpid, at the return address.
	int entries = 0, exits = 0, inside = 0;
	for (;;) {
		if (ptrace(PTRACE_SYSCALL, pid, 0, 0))
			fail("SYSCALL", errno, 0);
		st = waitstop(0);
		if (WIFEXITED(st)) {
			if (WEXITSTATUS(st) != 0)
				fail("child exit status", WEXITSTATUS(st), 0);
			break;
		}
		if (!WIFSTOPPED(st) || WSTOPSIG(st) != SIGTRAP)
			fail("syscall stop", st, 0);
		r = regs();
		if (r.orig_rax == 39 && r.rip == (uintptr_t)tgt + 7) {
			if (!inside)
				entries++;
			else if ((long)r.rax == pid)
				exits++;
			inside = !inside;
		} else if (r.orig_rax != 231 && r.orig_rax != 60) {
			fail("unexpected syscall stop", r.orig_rax, r.rip);
		}
	}
	if (entries != 2 || exits != 2) // (the first of the three calls ran in the steps above: one left after tgt+5, so 2 more)
		fail("getpid syscall stops", entries, exits);
	forkcase();
	printf("ptrace ok\n");
	return 0;
}
