# Write 8 KiB + sync, SYNC_N times (default 1000), on the volume: in place at offset 0 of a preallocated 16 MiB file
# (as pg_test_fsync and the WAL) with fdatasync and with fsync, then appending to a new file with fdatasync. Seconds for
# 1000 ops are ms per op. The host calls behind them are counted under GVISOR_PROFSTATS (results 3b).
mkdir -p /pgdata; f=/pgdata/sync.tmp; dd if=/dev/zero of=$f bs=1M count=16 2>/dev/null
# loop SYSCALL APPEND: 75 fdatasync, 74 fsync (x86-64)
loop() { perl -e 'open(F, $ARGV[2] ? ">" : "+<", $ARGV[0]) or die "open $!"; $b = "x" x 8192; for (1..$ARGV[3]) { $ARGV[2] or sysseek(F, 0, 0); syswrite(F, $b) == 8192 or die "write $!"; syscall($ARGV[1], fileno(F)) == 0 or die "sync $!" }' $f $1 $2 ${SYNC_N:-1000}; }
timeit sync_fdatasync_s loop 75 0
timeit sync_fsync_s loop 74 0
rm -f $f
timeit sync_append_fdatasync_s loop 75 1
rm -f $f
