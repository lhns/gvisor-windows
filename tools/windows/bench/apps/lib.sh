# Helpers of the app workloads (docs/results/1z-app-speed.md); prepended to each script. Times with /proc/uptime (0.01 s).
# Prints "RESULT <name> <value>"; a failed command prints "RESULT <name> fail", never a time.
now() { cut -d' ' -f1 /proc/uptime; }
span() { echo "$1 $2" | awk '{printf "%.2f", $1-$2}'; }
# timeit NAME CMD...: wall seconds of CMD, or fail (its last lines go to stderr)
timeit() { n=$1; shift; s=$(now); if "$@" >/tmp/o.$n 2>&1; then echo "RESULT $n $(span "$(now)" "$s")"; else echo "RESULT $n fail"; tail -n 5 /tmp/o.$n >&2; fi; }
