# 0073. Shared veneers overflow into a reserved range below the big %fs area

- Status: Accepted (owner, 2026-12-22)
- Date: 2026-12-21
- Refines: ADR 0025 (shared veneers reclaimed), ADR 0024 (the text cache relocates)

## Context

A syscall site whose patch displaces instructions after the syscall returns into its veneer, so the veneer sits at an address the platform assigns per site, the same in every address space (ADR 0025). Those addresses come from the 224 KiB area `[0x158000, 0x190000)`, which has room for about 3,600 veneers. Every live process holds the veneers of its own sites. A PIE executable lands at a new base in every exec, so each live process needs its own veneers.

The area fills at about 400 live processes (podman-portable stubload 50833353331: about 3,500 veneers held at 425 processes, flat at about 3,600 from then on). After that, relocating a cached patch is refused ("shared veneer area full": 0 at 200 processes, 62 native and 93 rewrite at 400, 1,944 and 1,790 at 1,400). Each exec then patches its executable itself and stores a new text-cache entry:

- **Exec time:** 4.8 s native and 8.0 s rewrite of extra patching over those 1,400 processes (`patched, relocation refused`), about 2.5 to 4.5 ms per exec.
- **Text cache:** it thrashes (2 resets idle, 48 in cleanstorm).
- **Commit:** every such process holds a section of its own. That is 0.30 to 0.34 MB per idle process. At the cleanstorm peak (50833366815, native, about 700 cleanups) it is 11.8 GB of text sections for 1,364 processes.
- **Syscalls:** about 21,000 sites got no shared veneer and went through the debugger.

## Decision

- **Overflow range.** When the area is full, shared veneers go to an overflow range at `[0x3FC0_0000, 0x4000_0000)` (4 MiB, about 65,000 veneers), just below the big %fs veneer area.
  - Its addresses are chosen platform-wide, like the area's, by the same registry.
  - It is used only after the first area is full. Idle veneers are given up only once both parts are full.
- **Per process.** The overflow is a reserved section of its own, mapped read-execute into the stub. Its pages are committed as veneers are written there, under the stub area's rule: an exhausted commit kills that guest process, never the Sentry.
  - A process that never overflows commits nothing there.
- **Guest address space.** The range is reserved against the guest in its memory manager, in both modes, like the big %fs area in rewrite mode.
- **Reach.** Every text that reaches the low area with a rel32 (`nearAll`) reaches the overflow, and no text out of the low area's reach (`farAll`) reaches it, so the patch choices do not change. `patchReloc` checks the rel32 to the veneer it got. `isStub` covers the range, so relocation moves its addresses.
- **Disk cache.** Veneer slots on disk (ADR 0067) may lie in either part.
- **Both parts full.** When the overflow is full too, idle veneers are given up as before (ADR 0025); with none idle, the site gets no shared veneer and a relocation is refused, as when the area was full before this ADR. The site then runs through the debugger. `TestSharedVeneerOverflowFull` checks it.
- **Test switch.** `WINSTUB_VENEER_OVERFLOW_ONLY=1` (CI and tests only) puts every shared veneer in the overflow, so that the suites run against it. The memory dump reports the shared veneer bytes handed out and held, to show that they level off under exec churn.

## Consequences

- **Gain.** Relocation keeps working up to about 18 times as many live processes, both modes. Execs past about 400 live processes no longer patch their executable, and the commit of their own text sections goes away.
- **Guest-visible.** The guest loses 4 MiB of address space at `0x3FC0_0000`.
  - In rewrite mode this joins the big %fs area's hole at `0x4000_0000`.
  - In native mode it is new.
  - A PIE larger than about 750 MB, loaded at `0x1000_0000` and up, could reach it, as it could reach the big %fs area in rewrite mode. A `brk` heap growing up to it stops there, and malloc then falls back to mmap.
- **Kernel memory.** Each stub holds one more reserved section of 4 MiB. Its kernel cost (paged pool for the section's page tables) is to be watched in "paged system KB each".
- **Unchanged.** Fork still relies on the same veneer address in parent and child, which the platform-wide allocation keeps. A forked child's overflow pages are written when its text is mapped, as for the first area.
