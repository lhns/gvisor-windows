/* ADR 0086 microbenchmark (CI only, never part of the engine): native %gs accesses (GS = the TEB) against the
 * veneers the winstub planner builds for the same sites (gen.h, from tools/windows/gssize/gsbench).
 *
 * The guest code reads and writes slots in the TEB's TlsSlots area (0x1500..0x1680). A veneer variant runs the
 * same bytes with the sites replaced by a jump (near: jmp rel32; far: jmp *slot, the slot at 0x41cccc00 as in
 * ADR 0026) and the guest's %gs base, a fake 8 KiB Thread block, in TlsSlots[2] (TebFS); TlsSlots[1] is the
 * veneers' scratch slot (TebSave). Nothing in a timed region calls the CRT.
 *
 * usage: gsbench info | list | run NAME|all [OUTFILE]
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cpuid.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <x86intrin.h>
#include "gen.h"

#define RUNS 9
#define TEB_TLS 0x1480
#define TEB_SAVE 0x1488
#define TEB_FS 0x1490
#define TEB_AREA 0x1500
#define TEB_AREA_END 0x1680
#define BLK_SIZE 0x2000
#define SLOT_BASE 0x41cccc00u

typedef uint64_t (*guest_fn)(uint64_t iters, uint64_t rbx);

static FILE *g_out;
static uint8_t g_saved[TEB_AREA_END - TEB_TLS];

static void say(const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof buf, fmt, ap);
  va_end(ap);
  fputs(buf, stdout);
  fflush(stdout);
  if (g_out) { fputs(buf, g_out); fflush(g_out); }
}

static uint8_t *teb(void) {
  uint8_t *t;
  __asm__ volatile("mov %%gs:0x30,%0" : "=r"(t));
  return t;
}

static void cpu_info(void) {
  char brand[49] = {0};
  unsigned r[4];
  for (unsigned i = 0; i < 3; i++) {
    __cpuid(0x80000002 + i, r[0], r[1], r[2], r[3]);
    memcpy(brand + 16 * i, r, 16);
  }
  typedef LONG(NTAPI * RtlVerFn)(PRTL_OSVERSIONINFOW);
  RTL_OSVERSIONINFOW v = {sizeof v};
  RtlVerFn fn = (RtlVerFn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion");
  if (fn) fn(&v);
  LARGE_INTEGER f;
  QueryPerformanceFrequency(&f);
  SYSTEM_INFO si;
  GetSystemInfo(&si);
  say("INFO cpu=\"%s\" windows=%lu.%lu.%lu cpus=%lu qpf=%lld\n", brand, v.dwMajorVersion, v.dwMinorVersion,
      v.dwBuildNumber, si.dwNumberOfProcessors, (long long)f.QuadPart);
}

static int cmp_d(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return x < y ? -1 : x > y;
}

typedef struct {
  uint8_t *region[3]; /* freed afterwards */
  uint8_t *blk;
  int ncall;
  guest_fn fn;
  uint8_t *code;
} env_t;

static void teb_fill(const scen_t *s, int kind, env_t *e) {
  uint8_t *t = teb();
  memcpy(g_saved, t + TEB_TLS, sizeof g_saved);
  uint8_t *base;
  if (kind == 0) {
    memset(t + TEB_AREA, 0, TEB_AREA_END - TEB_AREA);
    base = t;
  } else {
    memset(e->blk, 0, BLK_SIZE);
    *(uint64_t *)(t + TEB_FS) = (uint64_t)e->blk;
    base = e->blk;
  }
  *(uint64_t *)(base + GS_LOAD_OFF) = GS_LOAD_VAL;
  for (uint32_t i = 0; i < s->nslots; i++) *(uint64_t *)(base + s->slots[i].guest) = (uint64_t)(e->code + s->slots[i].blob);
}

static void teb_restore(void) { memcpy(teb() + TEB_TLS, g_saved, sizeof g_saved); }

/* The call veneers of the second round. Both load the target through the TebSave slot (as the planner's
 * veneer does) so no guest register is lost and nested veneers do not collide: the slot is read by the
 * call/jmp before the callee runs.
 * bal: ... call *%gs:save; jmp *ret (the callee sees a return address inside the veneer).
 * inplace trampoline (shared per offset): ... jmp *%gs:save (the site is `call *slot; nop`). */
static uint8_t *emit_call_veneer(uint8_t *d, uint32_t off, int bal, uint64_t ret) {
  uint32_t sv = TEB_SAVE, fs = TEB_FS;
  static const uint8_t h1[] = {0x65, 0x48, 0x89, 0x1c, 0x25}, h2[] = {0x65, 0x48, 0x8b, 0x1c, 0x25},
                       h3[] = {0x48, 0x8b, 0x9b}, h4[] = {0x65, 0x48, 0x87, 0x1c, 0x25},
                       cs[] = {0x65, 0xff, 0x14, 0x25}, js[] = {0x65, 0xff, 0x24, 0x25}, jr[] = {0xff, 0x25, 0, 0, 0, 0};
#define PUT(a) do { memcpy(d, a, sizeof a); d += sizeof a; } while (0)
#define PUT32(v) do { uint32_t t_ = (v); memcpy(d, &t_, 4); d += 4; } while (0)
  PUT(h1); PUT32(sv);
  PUT(h2); PUT32(fs);
  PUT(h3); PUT32(off);
  PUT(h4); PUT32(sv);
  if (bal) {
    PUT(cs); PUT32(sv);
    PUT(jr); memcpy(d, &ret, 8); d += 8;
  } else {
    PUT(js); PUT32(sv);
  }
  return d;
}

/* Builds the code of a variant (0 native, 1 near, 2 far, 3 balanced call veneers, 4 in-place call through slots; 3 and 4 are the near
 * variant with its `call *%gs:off` sites replaced); returns 0 and a reason when it cannot. */
static int prepare(const scen_t *s, int kind, env_t *e, const char **why) {
  memset(e, 0, sizeof *e);
  const variant_t *v = kind == 2 ? s->far_v : kind ? s->near_v : NULL;
  if (v && v->bad) { *why = "sites without a window or veneer"; return 0; }
  uint8_t *code, *ven = NULL;
  if (kind == 2 || kind == 4) {
    uint8_t *slots = VirtualAlloc((void *)0x41cc0000, 0x40000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    e->region[2] = slots;
    if (kind == 2) {
      code = VirtualAlloc(NULL, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
      ven = VirtualAlloc(NULL, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
      e->region[0] = code; e->region[1] = ven;
    } else {
      code = VirtualAlloc(NULL, 0x400000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
      e->region[0] = code;
      ven = code ? code + 0x200000 : NULL;
    }
    if (!code || !ven || !slots) { *why = "allocation (pinned slot area at 0x41cc0000)"; return 0; }
  } else {
    code = VirtualAlloc(NULL, 0x400000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!code) { *why = "allocation"; return 0; }
    e->region[0] = code;
    ven = code + 0x200000; /* within rel32 of the code */
  }
  memcpy(code, s->code, s->code_len);
  if (kind) {
    e->blk = VirtualAlloc(NULL, BLK_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!e->blk) { *why = "allocation"; return 0; }
    memcpy(ven, v->ven, v->ven_len);
    for (uint32_t i = 0; i < v->abs_len; i++) *(uint64_t *)(ven + v->abs[i]) += (uint64_t)code;
    for (uint32_t i = 0; i < v->np; i++) {
      const patch_t *p = &v->p[i];
      uint8_t *w = code + p->w0;
      uint8_t *vn = ven + p->ven_off;
      memset(w, 0xcc, p->wlen);
      if (kind != 2) {
        w[0] = 0xe9;
        *(int32_t *)(w + 1) = (int32_t)(vn - (w + 5));
      } else {
        uint32_t sa = SLOT_BASE + 8 * i;
        *(uint64_t *)(uintptr_t)sa = (uint64_t)vn;
        w[0] = 0xff; w[1] = 0x24; w[2] = 0x25;
        *(uint32_t *)(w + 3) = sa;
      }
    }
  }
  if (kind >= 3) {
    uint8_t *extra = ven + ((v->ven_len + 15) & ~15u);
    uint32_t nslot = 0, slot_off[64];
    for (uint32_t i = 0; i < v->np; i++) {
      const patch_t *p = &v->p[i];
      const uint8_t *o = s->code + p->w0;
      if (p->wlen != 8 || memcmp(o, "\x65\xff\x14\x25", 4)) continue;
      uint32_t off = *(const uint32_t *)(o + 4);
      uint8_t *w = code + p->w0;
      e->ncall++;
      if (kind == 3) {
        uint8_t *vn = extra;
        extra = emit_call_veneer(extra, off, 1, (uint64_t)(w + p->wlen));
        extra = (uint8_t *)(((uintptr_t)extra + 15) & ~(uintptr_t)15);
        w[0] = 0xe9;
        *(int32_t *)(w + 1) = (int32_t)(vn - (w + 5));
      } else {
        uint32_t j;
        for (j = 0; j < nslot && slot_off[j] != off; j++) {}
        if (j == nslot) {
          slot_off[nslot++] = off;
          uint8_t *tr = extra;
          extra = emit_call_veneer(extra, off, 0, 0);
          extra = (uint8_t *)(((uintptr_t)extra + 15) & ~(uintptr_t)15);
          *(uint64_t *)(uintptr_t)(SLOT_BASE + 8 * j) = (uint64_t)tr;
        }
        w[0] = 0xff; w[1] = 0x14; w[2] = 0x25;
        *(uint32_t *)(w + 3) = SLOT_BASE + 8 * j;
        w[7] = 0x90;
      }
    }
    if (!e->ncall) { *why = ""; return 0; }
  }
  e->code = code;
  e->fn = (guest_fn)code;
  return 1;
}

static void release(env_t *e) {
  for (int i = 0; i < 3; i++)
    if (e->region[i]) VirtualFree(e->region[i], 0, MEM_RELEASE);
  if (e->blk) VirtualFree(e->blk, 0, MEM_RELEASE);
}

static const char *kname[] = {"native", "near", "far", "bal", "inplace"};

static void run_scen(const scen_t *s) {
  double med[5] = {0}, mn[5] = {0};
  uint64_t ref = 0;
  LARGE_INTEGER qf;
  QueryPerformanceFrequency(&qf);
  for (int k = 0; k < 5; k++) {
    env_t e;
    const char *why = "";
    const variant_t *v = k == 1 ? s->near_v : k == 2 ? s->far_v : NULL;
    if (v)
      say("KINDS %s %s direct=%u window=%u pinned=%u none=%u veneer_bytes=%u\n", s->name, kname[k], v->kinds[0],
          v->kinds[1], v->kinds[2], v->kinds[3], v->ven_len);
    if (!prepare(s, k, &e, &why)) {
      if (*why) say("SKIP %s %s: %s\n", s->name, kname[k], why);
      release(&e);
      continue;
    }
    double ns[RUNS], tsc[RUNS];
    uint64_t ret = 0;
    int bad = 0;
    teb_fill(s, k, &e);
    e.fn(s->iters / 10, s->rbx); /* warm up */
    for (int r = 0; r < RUNS; r++) {
      LARGE_INTEGER a, b;
      QueryPerformanceCounter(&a);
      uint64_t c0 = __rdtsc();
      uint64_t got = e.fn(s->iters, s->rbx);
      uint64_t c1 = __rdtsc();
      QueryPerformanceCounter(&b);
      double ops = (double)s->iters * s->ops_per_iter;
      ns[r] = (double)(b.QuadPart - a.QuadPart) * 1e9 / (double)qf.QuadPart / ops;
      tsc[r] = (double)(c1 - c0) / ops;
      if (r == 0) ret = got; else if (got != ret) bad = 1;
    }
    teb_restore();
    release(&e);
    if (k == 0) ref = ret;
    double mt[RUNS];
    memcpy(mt, tsc, sizeof mt);
    qsort(ns, RUNS, sizeof ns[0], cmp_d);
    qsort(mt, RUNS, sizeof mt[0], cmp_d);
    mn[k] = ns[0];
    med[k] = ns[RUNS / 2];
    say("RESULT %s %s ops_per_run=%.0f min_ns=%.3f med_ns=%.3f min_tsc=%.2f med_tsc=%.2f ret=%llu%s%s\n", s->name,
        kname[k], (double)s->iters * s->ops_per_iter, ns[0], ns[RUNS / 2], mt[0], mt[RUNS / 2], (unsigned long long)ret,
        ret != ref ? " MISMATCH-WITH-NATIVE" : "", bad ? " UNSTABLE-RETURN" : "");
  }
  if (med[3] > 0 || med[4] > 0)
    say("CALLTABLE %s native=%.3f near=%.3f bal=%.3f inplace=%.3f | bal_vs_native=%.2f inplace_vs_native=%.2f bal_vs_near=%.2f inplace_vs_near=%.2f\n",
        s->name, med[0], med[1], med[3], med[4], med[3] / med[0], med[4] / med[0], med[3] / med[1], med[4] / med[1]);
  say("TABLE %s native_med=%.3f near_med=%.3f far_med=%.3f near_x=%.2f far_x=%.2f | native_min=%.3f near_min=%.3f far_min=%.3f\n",
      s->name, med[0], med[1], med[2], med[0] > 0 ? med[1] / med[0] : 0, med[0] > 0 ? med[2] / med[0] : 0, mn[0],
      mn[1], mn[2]);
}

int main(int argc, char **argv) {
  if (argc >= 4) g_out = fopen(argv[3], "ab");
  if (argc >= 2 && !strcmp(argv[1], "list")) {
    for (int i = 0; i < NSCEN; i++) printf("%s\n", g_scen[i].name);
    return 0;
  }
  cpu_info();
  if (argc < 3 || strcmp(argv[1], "run")) return 0;
  SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
  SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
  SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1 << (GetCurrentProcessorNumber() % 64));
  int found = 0;
  for (int i = 0; i < NSCEN; i++)
    if (!strcmp(argv[2], "all") || !strcmp(argv[2], g_scen[i].name)) {
      run_scen(&g_scen[i]);
      found = 1;
    }
  if (!found) say("no scenario %s\n", argv[2]);
  return 0;
}
