# 0048. Opt-in translated mode: selected programs run under DynamoRIO

- Status: Draft (spike worker, 2026-12-04, on the evidence of results 3w). Not built. Blocked by DynamoRIO's %gs TLS (results 3w); the number is provisional until the coordinator assigns it.
- Date: 2026-12-04
- Would amend: ADR 0047 and ADR 0030 for translated processes only. Their decisions stand for every other process.

## Context
- The platform patches `syscall` and, in the rewrite modes, %fs instructions in guest memory (ADR 0010, 0020). Data that decodes as such an instruction in executable memory gets changed: `jitdata rx` (ADR 0047), OpenSSL's tables before ADR 0042. ADR 0030 and 0047 trade that against raw syscalls in RWX or R-X memory. No rule can serve both cases.
- A same-ISA binary translator never executes the program's own bytes. It copies blocks into its code cache and ends them at syscalls. The owner's v3compat already runs Java, Node and duckdb under the owner's DynamoRIO fork on Linux, through the static launcher `v3compat-run` (v3compat ADR 0009). It handles every syscall in DynamoRIO's dispatcher (`-no_ignore_syscalls`, v3compat ADR 0011).
- Results 3w ran upstream DynamoRIO 11.92 and v3compat 0.1.0 in all three legs. Both die in DynamoRIO's TLS setup, before the program's first instruction:
  - On x86-64, DynamoRIO keeps its TLS in %gs. `arch_prctl(ARCH_SET_GS)` gets EPERM, because winstub refuses it (`UserModifiedGS`): %gs is the stub's TEB.
  - The fallbacks fail too: `set_thread_area` gets ENOSYS, `modify_ldt` gets EPERM. The first %gs access then gets SIGSEGV.
  - Windows resets the user %gs base to the TEB at every context switch, as it resets %fs (results 0b). A guest %gs base would therefore be lost silently, with no fault to repair it.
- Under gVisor's own runsc on Linux both launchers run python, Java, javac and `jitdata rx` byte-exact: the Sentry itself is not the obstacle, winstub's segments are (results 3w).
- On Linux the same image costs (runc, results 3w): CPU loop 4.5x, python startup +0.23 s, `java -version` 0.02 s to 1.3 s, javac 0.4 s to 32 s, RSS +3 to +55 MB. That matches v3compat's plan (javac 0.8 s to 78-93 s). Translation cannot be the default, only an opt-in for programs that need it.
- The Sentry already sees candidate signals (results 3w, `GVISOR_DRSIGNALS`):
  - anonymous memory mapped or made executable: every JIT does this, so it says nothing;
  - syscall instructions in anonymous memory made read-execute: what ADR 0047 patches;
  - the tripwire.

## Decision (proposed)
- **Runtime:** v3compat's runtime as it is: the owner's DynamoRIO fork with `v3compat-run`, from v3compat's release tarball.
  - podman-portable pins it by version and sha256, as it pins GVISOR_WINDOWS_REF.
  - It ships in the engine image, read-only (for example `/usr/libexec/podman-portable/v3compat`).
  - No second DynamoRIO setup lives in this repo. AVX2 emulation on CPUs without AVX2 comes with it.
- **Selection** stays in the engine. Precedence: explicit opt-out, explicit opt-in, then the learned list.
  - **Per container:** the annotation `io.podman-portable.translate=all`, also set by a podman-portable flag (`run --translate`). The engine's OCI hook prefixes the container's process with `v3compat-run --`, as v3compat-runtime does on Linux.
  - **Per program:** the annotation `io.podman-portable.translate=/path[:/path...]`. The Sentry's execve runs such a path as `v3compat-run -- path args`. DynamoRIO follows execs itself, so children of a translated program stay translated.
  - **Learned:** a process that trips the tripwire, or whose anonymous memory made read-execute holds a syscall that gets patched, puts its executable's content hash (sha256, cached per device, inode, size and mtime) on a list in the engine store. The next exec of a file with that hash runs translated. A process that is already running is not switched: DynamoRIO's external attach is ptrace-based and only partly supported on x86, and its pages were already patched. Anonymous executable memory alone does not count, because every JIT makes some.
- **In a translated process** the Sentry patches only the text of the pinned `libdynamorio.so` (identified by its hash) and DynamoRIO's generated code. It patches none of the program's memory, so the program's bytes stay exact.
- **Prerequisites** (not met; each one decides whether the mode can exist):
  1. DynamoRIO's TLS off %gs: a fork build that keeps DynamoRIO's TLS on %fs and mangles the program's %fs uses. DynamoRIO's 32-bit build already does this with the two segments' roles swapped, and `-mangle_app_seg` is the default on Linux.
     - In the native leg, %fs is applied and repaired after a deschedule (results 0b).
     - In the rewrite legs, %fs instructions in DynamoRIO's RWX code cache run through the debugger at each access (ADR 0030), one debug event per indirect branch. Translated mode is therefore native-leg only (CPUs with FSGSBASE), unless the platform rewrites %fs in the code cache of a translated process.
  2. App syscalls run from patched memory: DynamoRIO's `do_syscall` lives in generated code. That code is patched only while its protection is on (`-protect_mask 0x100`, the default; R-X after each change, ADR 0047). Alternatively, the fork runs app syscalls through a `syscall` in `libdynamorio.so`'s text. `-protect_mask 0` (v3compat's `V3COMPAT_UNPROTECTED_GENCODE`) must stay off.
  3. The Sentry's per-process "translated" flag and the patch exemption above.
- **Shared knowledge** between this project and v3compat about what is code and what is data is a spec and a shared test corpus: jitdata, the OpenSSL tables, JIT and unpacker cases. It is not a shared library: one side is the Go Sentry, the other a C DynamoRIO client.

## Consequences
- Programs that keep data in executable memory, or emit raw syscalls into it, can run correctly when selected, at the cost above. Nothing changes for everyone else.
- The engine image grows by the v3compat tarball (1.1 MB packed for 0.1.0).
- Recommended to v3compat (not changed here):
  - a launch mode without the AVX2 client (plain DynamoRIO, cheaper startup), or a statement that the client is cheap enough;
  - the %fs TLS build of the fork (prerequisite 1);
  - app syscalls through DynamoRIO's text, or a guarantee that generated-code protection stays on (prerequisite 2);
  - a release newer than 0.1.0 with the fork's signal and vfork fixes.
- If prerequisite 1 is not taken up, this draft is superseded by a decision not to build the mode. Node `platform-dynamorio-mode` records which.
