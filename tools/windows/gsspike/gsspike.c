/* ADR 0086 spike: does a user-mode GS base written with wrgsbase survive, in the writing thread, across a
 * yield, a page fault, a sleep with CPU migration, a debugger-handled exception, and a timer interrupt?
 * CI only, never part of the engine. Inside a region (GS = sentinel) nothing may touch %gs: no CRT, no
 * Windows API; the events are raw ntdll stubs, inline asm, or a ud2 for the debugger.
 *
 * usage: gsspike drive OUT USER            run every scenario x {1,4} threads, one child process each
 *        gsspike run OUT USER SCEN THREADS (child of drive) SCEN in a b c d e
 *        gsspike dchild OUT USER THREADS   (the debuggee of scenario d)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cpuid.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG(NTAPI *NtDelayFn)(BOOLEAN, PLARGE_INTEGER);
typedef LONG(NTAPI *NtYieldFn)(void);
typedef LONG(NTAPI *RtlVerFn)(PRTL_OSVERSIONINFOW);
typedef LONG(NTAPI *NtTimerResFn)(ULONG, BOOLEAN, PULONG);

static const char *g_out = NULL, *g_user = "?";
static volatile int g_probing;
static NtYieldFn g_yield;
static NtDelayFn g_delay;
static uint64_t g_tsc_per_ms;
static DWORD_PTR g_cpus[64];
static int g_ncpu;

static void emit(const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof buf, fmt, ap);
  va_end(ap);
  fputs(buf, stdout);
  fflush(stdout);
  if (g_out) {
    FILE *f = fopen(g_out, "ab");
    if (f) { fputs(buf, f); fclose(f); }
  }
}

/* ---- regions: GS = sentinel between the first wrgsbase and the last; TEB saved in r12 ---- */

/* Calls an ntdll stub (no GS use) while GS holds the sentinel. */
static __attribute__((noinline)) uint64_t region_call(void *fn, uint64_t a1, uint64_t a2, uint64_t s, uint64_t *teb) {
  uint64_t got;
  __asm__ volatile(
      "rdgsbase %%r12\n\t"
      "wrgsbase %%rsi\n\t"
      "mov %%rsp, %%r13\n\t"
      "sub $32, %%rsp\n\t"
      "and $-16, %%rsp\n\t"
      "call *%%rbx\n\t"
      "mov %%r13, %%rsp\n\t"
      "rdgsbase %%rdi\n\t"
      "wrgsbase %%r12\n\t"
      "mov %%r12, %%rsi\n\t"
      : "=D"(got), "+S"(s), "+c"(a1), "+d"(a2), "+b"(fn)
      :
      : "rax", "r8", "r9", "r10", "r11", "r12", "r13", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "memory", "cc");
  *teb = s;
  return got;
}

/* First write to a fresh VirtualAlloc'd page: a demand-zero fault in the region. */
static __attribute__((noinline)) uint64_t region_pf(volatile char *p, uint64_t s, uint64_t *teb) {
  uint64_t got;
  __asm__ volatile(
      "rdgsbase %%r12\n\t"
      "wrgsbase %%rsi\n\t"
      "movb $1, (%%rbx)\n\t"
      "rdgsbase %%rdi\n\t"
      "wrgsbase %%r12\n\t"
      "mov %%r12, %%rsi\n\t"
      : "=D"(got), "+S"(s)
      : "b"(p)
      : "r12", "memory", "cc");
  *teb = s;
  return got;
}

/* ud2 for the debugger to step over (it advances Rip by 2). */
static __attribute__((noinline)) uint64_t region_ud2(uint64_t s, uint64_t *teb) {
  uint64_t got;
  __asm__ volatile(
      "rdgsbase %%r12\n\t"
      "wrgsbase %%rsi\n\t"
      "ud2\n\t"
      "rdgsbase %%rdi\n\t"
      "wrgsbase %%r12\n\t"
      "mov %%r12, %%rsi\n\t"
      : "=D"(got), "+S"(s)
      :
      : "r12", "memory", "cc");
  *teb = s;
  return got;
}

/* Pure user-mode spin on rdtsc for `dur` ticks: only timer interrupts happen. */
static __attribute__((noinline)) uint64_t region_spin(uint64_t dur, uint64_t s, uint64_t *teb) {
  uint64_t got;
  __asm__ volatile(
      "rdgsbase %%r12\n\t"
      "wrgsbase %%rsi\n\t"
      "rdtsc\n\t"
      "shl $32, %%rdx\n\t"
      "or %%rdx, %%rax\n\t"
      "add %%rbx, %%rax\n\t"
      "mov %%rax, %%r13\n\t"
      "1:\n\t"
      "rdtsc\n\t"
      "shl $32, %%rdx\n\t"
      "or %%rdx, %%rax\n\t"
      "cmp %%r13, %%rax\n\t"
      "jb 1b\n\t"
      "rdgsbase %%rdi\n\t"
      "wrgsbase %%r12\n\t"
      "mov %%r12, %%rsi\n\t"
      : "=D"(got), "+S"(s)
      : "b"(dur)
      : "rax", "rdx", "r12", "r13", "memory", "cc");
  *teb = s;
  return got;
}

/* ---- scenarios ---- */

typedef struct {
  int idx, iters;
  char scen;
  uint64_t surv, teb, other, samples[4];
  int ns;
} T;

static void record(T *t, uint64_t s, uint64_t teb, uint64_t got) {
  if (got == s) t->surv++;
  else if (got == teb) t->teb++;
  else {
    t->other++;
    if (t->ns < 4) t->samples[t->ns++] = got;
  }
}

static DWORD WINAPI worker(LPVOID p) {
  T *t = p;
  uint64_t teb, got;
  for (int i = 0; i < t->iters; i++) {
    uint64_t s = 0x00005A5A00000000ull | ((uint64_t)t->idx << 20) | (uint64_t)i;
    switch (t->scen) {
    case 'a':
      got = region_call((void *)g_yield, 0, 0, s, &teb);
      break;
    case 'b': {
      volatile char *pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
      if (!pg) { t->other++; continue; }
      got = region_pf(pg, s, &teb);
      VirtualFree((void *)pg, 0, MEM_RELEASE);
      break;
    }
    case 'c': {
      SetThreadAffinityMask(GetCurrentThread(), g_cpus[(i + t->idx) % g_ncpu]);
      LARGE_INTEGER li;
      li.QuadPart = -(LONGLONG)(1 + i % 20) * 10000;
      got = region_call((void *)g_delay, 0, (uint64_t)&li, s, &teb);
      break;
    }
    case 'd':
      got = region_ud2(s, &teb);
      break;
    default:
      got = region_spin(g_tsc_per_ms * 50, s, &teb);
      break;
    }
    record(t, s, teb, got);
  }
  return 0;
}

static int run_scen(char sc, int nthreads, int iters) {
  T ts[16] = {0};
  HANDLE h[16];
  for (int i = 0; i < nthreads; i++) {
    ts[i].idx = i;
    ts[i].iters = iters;
    ts[i].scen = sc;
    h[i] = CreateThread(NULL, 0, worker, &ts[i], 0, NULL);
  }
  WaitForMultipleObjects(nthreads, h, TRUE, INFINITE);
  uint64_t surv = 0, teb = 0, other = 0;
  char smp[256] = "";
  for (int i = 0; i < nthreads; i++) {
    surv += ts[i].surv; teb += ts[i].teb; other += ts[i].other;
    for (int k = 0; k < ts[i].ns && strlen(smp) < 200; k++) {
      const char *sep = smp[0] ? "," : "";
      sprintf(smp + strlen(smp), "%s0x%llx", sep, (unsigned long long)ts[i].samples[k]);
    }
  }
  emit("RESULT %-8s %-4c %7d %7d %9llu %7llu %7llu %s\n", g_user, sc, nthreads, iters * nthreads,
       (unsigned long long)surv, (unsigned long long)teb, (unsigned long long)other, smp);
  return 0;
}

/* ---- FSGSBASE check ---- */

static LONG CALLBACK veh(PEXCEPTION_POINTERS ep) {
  if (g_probing && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION) {
    ep->ContextRecord->Rip += 5; /* rdgsbase rax is 5 bytes */
    g_probing = 2;
    return EXCEPTION_CONTINUE_EXECUTION;
  }
  return EXCEPTION_CONTINUE_SEARCH;
}

/* 1 = usable, 0 = CPUID lacks it, -1 = CPU has it but the OS has not enabled CR4.FSGSBASE */
static int fsgsbase_state(void) {
  unsigned a, b, c, d;
  if (!__get_cpuid_count(7, 0, &a, &b, &c, &d) || !(b & 1)) return 0;
  PVOID h = AddVectoredExceptionHandler(1, veh);
  g_probing = 1;
  uint64_t v;
  __asm__ volatile("rdgsbase %%rax" : "=a"(v) : : "memory");
  int ok = g_probing == 1;
  g_probing = 0;
  RemoveVectoredExceptionHandler(h);
  return ok ? 1 : -1;
}

static void setup(void) {
  HMODULE nt = GetModuleHandleA("ntdll.dll");
  g_yield = (NtYieldFn)GetProcAddress(nt, "NtYieldExecution");
  g_delay = (NtDelayFn)GetProcAddress(nt, "NtDelayExecution");
  NtTimerResFn setres = (NtTimerResFn)GetProcAddress(nt, "NtSetTimerResolution");
  ULONG cur;
  if (setres) setres(5000, TRUE, &cur); /* 0.5 ms: sleeps of 1-20 ms stay near their length */
  DWORD_PTR pm, sm;
  GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm);
  for (int i = 0; i < 64; i++)
    if (pm & ((DWORD_PTR)1 << i)) g_cpus[g_ncpu++] = (DWORD_PTR)1 << i;
  LARGE_INTEGER f, q0, q1;
  QueryPerformanceFrequency(&f);
  QueryPerformanceCounter(&q0);
  unsigned lo, hi;
  __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
  uint64_t t0 = ((uint64_t)hi << 32) | lo;
  do QueryPerformanceCounter(&q1); while ((q1.QuadPart - q0.QuadPart) * 1000 < f.QuadPart * 100);
  __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
  g_tsc_per_ms = ((((uint64_t)hi << 32) | lo) - t0) / 100;
}

/* ---- processes ---- */

static int spawn_wait(char *cmd, DWORD timeout_ms, DWORD flags, DWORD *exit_code) {
  STARTUPINFOA si = {sizeof si};
  PROCESS_INFORMATION pi;
  if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, flags, NULL, NULL, &si, &pi)) return -1;
  CloseHandle(pi.hThread);
  int r = 0;
  if (WaitForSingleObject(pi.hProcess, timeout_ms) != WAIT_OBJECT_0) {
    TerminateProcess(pi.hProcess, 124);
    WaitForSingleObject(pi.hProcess, 5000);
    r = 1;
  }
  GetExitCodeProcess(pi.hProcess, exit_code);
  CloseHandle(pi.hProcess);
  return r;
}

/* Scenario d: this process is the debugger of a child copy running the ud2 region. */
static int run_debugger(int nthreads) {
  char exe[MAX_PATH], cmd[2048];
  GetModuleFileNameA(NULL, exe, sizeof exe);
  snprintf(cmd, sizeof cmd, "\"%s\" dchild \"%s\" %s %d", exe, g_out ? g_out : "", g_user, nthreads);
  STARTUPINFOA si = {sizeof si};
  PROCESS_INFORMATION pi;
  if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi)) {
    emit("RESULT %-8s d    %7d CRASH CreateProcess failed %lu\n", g_user, nthreads, GetLastError());
    return 1;
  }
  CloseHandle(pi.hThread);
  DWORD exitcode = 0;
  long handled = 0;
  for (;;) {
    DEBUG_EVENT ev;
    if (!WaitForDebugEvent(&ev, 120000)) {
      TerminateProcess(pi.hProcess, 124);
      emit("RESULT %-8s d    %7d CRASH debugger timeout after %ld ud2\n", g_user, nthreads, handled);
      return 1;
    }
    DWORD cont = DBG_CONTINUE;
    int done = 0;
    switch (ev.dwDebugEventCode) {
    case EXCEPTION_DEBUG_EVENT: {
      EXCEPTION_RECORD *r = &ev.u.Exception.ExceptionRecord;
      if (r->ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION && ev.u.Exception.dwFirstChance) {
        HANDLE th = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, ev.dwThreadId);
        CONTEXT c;
        memset(&c, 0, sizeof c);
        c.ContextFlags = CONTEXT_CONTROL;
        if (th && GetThreadContext(th, &c)) {
          c.Rip += 2;
          SetThreadContext(th, &c);
          handled++;
        }
        if (th) CloseHandle(th);
      } else if (r->ExceptionCode != EXCEPTION_BREAKPOINT) {
        cont = DBG_EXCEPTION_NOT_HANDLED;
      }
      break;
    }
    case CREATE_PROCESS_DEBUG_EVENT:
      if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
      break;
    case LOAD_DLL_DEBUG_EVENT:
      if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
      break;
    case EXIT_PROCESS_DEBUG_EVENT:
      exitcode = ev.u.ExitProcess.dwExitCode;
      done = 1;
      break;
    }
    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    if (done) break;
  }
  CloseHandle(pi.hProcess);
  emit("INFO %-8s d    %7d debugger stepped over %ld ud2, debuggee exit 0x%lx\n", g_user, nthreads, handled, exitcode);
  return exitcode != 0;
}

static int iters_for(char sc) {
  switch (sc) {
  case 'c': return 4000; /* 10,000 x ~10 ms x 4 runs would not fit the job */
  case 'd': return 2000;
  case 'e': return 1000; /* 50 ms each */
  default: return 10000;
  }
}

static void info(void) {
  unsigned r[12];
  char brand[49] = "";
  for (unsigned i = 0; i < 3; i++) {
    __get_cpuid(0x80000002 + i, &r[i * 4], &r[i * 4 + 1], &r[i * 4 + 2], &r[i * 4 + 3]);
  }
  memcpy(brand, r, 48);
  RTL_OSVERSIONINFOW v = {sizeof v};
  RtlVerFn gv = (RtlVerFn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion");
  if (gv) gv(&v);
  emit("INFO cpu=\"%s\" windows=%lu.%lu.%lu cpus=%d tsc_per_ms=%llu\n", brand, v.dwMajorVersion, v.dwMinorVersion,
       v.dwBuildNumber, g_ncpu, (unsigned long long)g_tsc_per_ms);
}

int main(int argc, char **argv) {
  if (argc < 4) { fprintf(stderr, "usage: see header\n"); return 2; }
  const char *mode = argv[1];
  g_out = argv[2][0] ? argv[2] : NULL;
  g_user = argv[3];
  setup();
  if (!strcmp(mode, "drive")) {
    info();
    int st = fsgsbase_state();
    if (st <= 0) {
      emit("RESULT %-8s -    -       -         -       -       - FSGSBASE %s\n", g_user,
           st == 0 ? "not in CPUID" : "not enabled by the OS (CR4.FSGSBASE clear, #UD)");
      return 0;
    }
    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    for (const char *sc = "abcde"; *sc; sc++)
      for (int n = 1; n <= 4; n += 3) {
        char cmd[2048];
        snprintf(cmd, sizeof cmd, "\"%s\" run \"%s\" %s %c %d", exe, g_out ? g_out : "", g_user, *sc, n);
        DWORD ec = 0;
        int r = spawn_wait(cmd, 400000, 0, &ec);
        if (r || ec)
          emit("RESULT %-8s %-4c %7d CRASH %s exit=0x%lx\n", g_user, *sc, n, r ? "timeout" : "", ec);
      }
    return 0;
  }
  if (fsgsbase_state() != 1) return 3;
  if (!strcmp(mode, "run") && argc >= 6) {
    char sc = argv[4][0];
    int n = atoi(argv[5]);
    return sc == 'd' ? run_debugger(n) : run_scen(sc, n, iters_for(sc));
  }
  if (!strcmp(mode, "dchild") && argc >= 5) return run_scen('d', atoi(argv[4]), iters_for('d'));
  return 2;
}
