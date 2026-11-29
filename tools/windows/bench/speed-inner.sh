#!/bin/sh
# The speed table's in-container workloads (docs/results/1w-speed-table.md), for busybox (alpine).
# Prints "RESULT <name> <seconds>", timed with /proc/uptime (0.01 s).
now() { cut -d' ' -f1 /proc/uptime; }
timeit() { n=$1; shift; s=$(now); "$@" >/dev/null 2>&1; e=$(now); echo "RESULT $n $(echo "$e $s" | awk '{printf "%.2f", $1-$2}')"; }
forkexec() { i=0; while [ $i -lt 1000 ]; do /bin/true; i=$((i+1)); done; }
# 20k files of 1 KiB in 2000 directories
create() { mkdir -p /w; seq 0 1999 | awk '{print "/w/d" $1}' | xargs mkdir -p; seq 0 1999 | awk 'BEGIN { s = sprintf("%1023s", "x") } { for (f = 0; f < 10; f++) { p = "/w/d" $1 "/f" f; print s > p; close(p) } }'; }
statall() { find /w -type f | xargs stat -c %s; }
delall() { rm -rf /w; }
cpu() { awk 'BEGIN { for (i = 0; i < 30000000; i++) s += i * i; print s }'; }
timeit forkexec_1000 forkexec
timeit files_create create
timeit files_stat statall
timeit files_delete delall
timeit cpu_loop cpu
