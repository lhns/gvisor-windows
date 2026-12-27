#!/bin/sh
# Builds the glibc guests in a Debian container: its glibc is built for baseline
# x86-64, unlike the runner's (static binaries linked against the runner's libc.a
# execute AVX instructions in their start-up code and die on CPUs without AVX, e.g.
# the QEMU development machine). Usage: build-glibc.sh OUTDIR [all]
# Dynamic guests' libraries are copied to OUTDIR/glibclibs with their paths.
set -e
O=$1; G=test/guests
mkdir -p $O
gcc -static -no-pie -O1 -fstack-protector-all -o $O/hello $G/hello.c
gcc -static -no-pie -O1 -o $O/fscall_storm $G/fscall_storm.c
gcc -static -no-pie -O1 -o $O/unixsock $G/unixsock.c
gcc -static -no-pie -O1 -o $O/cfr $G/cfr.c
gcc -static -no-pie -O1 -pthread -o $O/clocks $G/clocks.c
gcc -static -no-pie -O1 -pthread -o $O/vdso $G/vdso.c
gcc -static -no-pie -O1 -o $O/avx512 $G/avx512.c
gcc -static -no-pie -O1 -o $O/halfclose $G/halfclose.c
gcc -static -no-pie -O1 -o $O/commitfail $G/commitfail.c
gcc -static -no-pie -O1 -o $O/commitchurn $G/commitchurn.c
# Idle processes must not slow the Sentry down (node platform-commit-edge-stuck-engine).
gcc -static -no-pie -O1 -pthread -o $O/idlefork $G/idlefork.c
# 4 KiB of table in .text that no FDE covers, with syscall and %fs byte patterns in it. (A static
# link has no .eh_frame_hdr by default, and the rule needs it: --eh-frame-hdr.)
gcc -o $O/ttgen $G/ttgen.c && $O/ttgen >$O/tt.S
gcc -static -no-pie -O1 -Wl,--eh-frame-hdr -o $O/texttable $G/texttable.c $O/tt.S && rm $O/ttgen $O/tt.S
# A thread start through clone3 in dynamic glibc (run with the libraries of dbin).
mkdir -p $O/dbin
gcc -O1 -pthread -o $O/dbin/clone3dyn $G/clone3dyn.c
[ "$2" = all ] || exit 0
gcc -static -no-pie -O1 -fstack-protector-all -o $O/hello_glibc $G/hello.c
gcc -static-pie -O1 -fstack-protector-all -o $O/hello_glibc_pie $G/hello.c
gcc -static -no-pie -O1 -o $O/fork_glibc $G/fork.c
# A tracer and its tracee: breakpoints, single steps and syscall stops (engine-win-ptrace).
gcc -static -no-pie -O1 -o $O/ptrace $G/ptrace.c
# A traced leader that exits before its threads, reaped by its parent (runsc-container-running-after-exit).
gcc -static -no-pie -O1 -pthread -o $O/tracedexit $G/tracedexit.c
# Absolute sleeps and timers never wake before their deadline (sentry-abs-sleep-wakes-early).
gcc -static -no-pie -O1 -o $O/earlywake $G/earlywake.c
gcc -static -no-pie -O1 -o $O/keys $G/keys.c
gcc -static -no-pie -O1 -o $O/mntattr $G/mntattr.c
gcc -static -no-pie -O1 -o $O/jit_glibc $G/jit.c
# Data next to code in RWX memory and %fs loads from it (results 2x, ADR 0030).
gcc -static -no-pie -O1 -o $O/jitdata $G/jitdata.c
gcc -static -no-pie -O1 -o $O/clonesys $G/clonesys.c
gcc -static -no-pie -O1 -o $O/clonesys_ns $G/clonesys.c
gcc -O1 -fstack-protector-all -o $O/hello_dyn $G/hello.c
gcc -O1 -no-pie -o $O/hello_dyn_nopie $G/hello.c
gcc -O1 -shared -fPIC -o $O/libplug.so $G/plug.c
gcc -O1 -o $O/dlopen_glibc $G/dlopen.c -ldl
# Data in the R E segment (old toolchains' layout): must come out unpatched (results 2w).
gcc -O1 -shared -fPIC -Wl,-z,noseparate-code -DNOSEP_LIB -o $O/libnosep.so $G/nosep.c
gcc -O1 -Wl,-z,noseparate-code -o $O/nosep $G/nosep.c -L$O -lnosep -Wl,-rpath,/lib
gcc -static -no-pie -O1 -o $O/exec $G/exec.c
gcc -static -no-pie -O1 -pthread -o $O/signals $G/signals.c
gcc -static -no-pie -O1 -pthread -o $O/threads $G/threads.c
gcc -O1 -pthread -o $O/threads_dyn $G/threads.c
mkdir -p $O/glibclibs
for b in $O/hello_dyn $O/dlopen_glibc $O/threads_dyn; do
  ldd $b | grep -o '/[^ ]*' | while read l; do cp --parents -L "$l" $O/glibclibs/; done
done
# Bun-compiled programs (Claude Code, opencode) and python-build-standalone also link these stubs of glibc 2.34+.
cp --parents -L /lib/x86_64-linux-gnu/libm.so.6 /lib/x86_64-linux-gnu/libgcc_s.so.1 /lib/x86_64-linux-gnu/libpthread.so.0 /lib/x86_64-linux-gnu/libdl.so.2 /lib/x86_64-linux-gnu/librt.so.1 /lib/x86_64-linux-gnu/libutil.so.1 $O/glibclibs/
