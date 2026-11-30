# N x (write 8 KiB at offset 0 of a 16 MiB file, fdatasync), then the same with fsync, on the volume; N from SYNC_N in
# the script (default 1000). The host calls behind them are counted under GVISOR_PROFSTATS (results 3b).
mkdir -p /pgdata; f=/pgdata/sync.tmp; dd if=/dev/zero of=$f bs=1M count=16 2>/dev/null
loop() { perl -e 'open(F, "+<", $ARGV[0]) or die "open $!"; $b = "x" x 8192; for (1..$ARGV[2]) { sysseek(F, 0, 0); syswrite(F, $b) == 8192 or die "write $!"; syscall($ARGV[1], fileno(F)) == 0 or die "sync $!" }' $f $1 ${SYNC_N:-1000}; }
timeit sync_fdatasync_s loop 75
timeit sync_fsync_s loop 74
rm -f $f
