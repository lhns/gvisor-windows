#!/bin/sh
# Java check (results 2x), run in eclipse-temurin:21-jdk by ci-run.ps1: java -version, javac, jshell,
# threads and GC pressure. Every line the check compares starts with "OK " or "FAIL ".
# JVM_DIAG=1 also runs the program in diagnostic variants (no JIT, C1 only).
export JAVA_TOOL_OPTIONS='-XX:ErrorFile=/tmp/hs_err_%p.log'
cd /tmp
# The key parts of each crash report: the summary, the thread (frames, siginfo, registers,
# the code around pc), without the long register-to-memory map.
hs() {
  for f in /tmp/hs_err_*.log; do
    [ -f "$f" ] || continue
    echo "=== $f"
    awk '/^Register to memory mapping/{skip=1} /^Top of Stack/{skip=0} /^---------------  P R O C E S S/{exit} !skip' "$f" | head -300
    echo "--- dynamic libraries"
    sed -n '/^Dynamic libraries:/,/^$/p' "$f" | grep -v '\.jsa\|/locale' | head -120
    rm -f "$f"
  done
}
run() { # name, timeout, command...
  n=$1; t=$2; shift 2
  s=$(date +%s)
  timeout "$t" "$@" >/tmp/out.txt 2>&1; rc=$?
  echo "--- $n: exit $rc after $(( $(date +%s) - s )) s"
  grep -v 'Picked up JAVA_TOOL_OPTIONS' /tmp/out.txt | head -60
  hs
}
cat >Check.java <<'EOF'
import java.util.*;
import java.util.concurrent.*;

public class Check {
  static long counter;
  static synchronized void inc() { counter++; }

  public static void main(String[] a) throws Exception {
    switch (a[0]) {
      case "hello" -> System.out.println("OK hello " + (12345 * 7));
      case "threads" -> threads();
      case "gc" -> gc(Integer.parseInt(a[1]));
    }
  }

  // 8 threads: a synchronized counter and a ConcurrentHashMap of counts.
  static void threads() throws Exception {
    ConcurrentHashMap<Integer, Long> m = new ConcurrentHashMap<>();
    Thread[] ts = new Thread[8];
    for (int i = 0; i < ts.length; i++) {
      final int id = i;
      ts[i] = new Thread(() -> {
        for (int j = 0; j < 200_000; j++) {
          inc();
          m.merge((j * 31 + id) % 1000, 1L, Long::sum);
        }
      });
      ts[i].start();
    }
    for (Thread t : ts) t.join();
    long sum = 0, h = 0;
    for (var e : new TreeMap<>(m).entrySet()) { sum += e.getValue(); h = h * 31 + e.getKey() * 7 + e.getValue(); }
    System.out.println("OK threads counter=" + counter + " keys=" + m.size() + " sum=" + sum + " hash=" + h);
  }

  // GC pressure for at least the given seconds: 4 threads build and drop object graphs in
  // rounds; every round must give the same checksum, which is printed once.
  static void gc(int seconds) throws Exception {
    long end = System.nanoTime() + seconds * 1_000_000_000L;
    ExecutorService ex = Executors.newFixedThreadPool(4);
    Set<Long> sums = ConcurrentHashMap.newKeySet();
    int rounds = 0;
    do {
      List<Future<Long>> fs = new ArrayList<>();
      for (int t = 0; t < 4; t++) {
        final int seed = t;
        fs.add(ex.submit(() -> {
          long s = 0;
          for (int k = 0; k < 20; k++) {
            List<int[]> l = new ArrayList<>();
            Map<String, Integer> hm = new HashMap<>();
            for (int i = 0; i < 20_000; i++) {
              int[] x = new int[16 + (i % 32)];
              x[0] = i ^ seed; x[x.length - 1] = k;
              l.add(x);
              if (i % 7 == 0) hm.put("k" + i, i);
            }
            for (int[] x : l) s += x[0] + x[x.length - 1] + x.length;
            s += hm.size() + hm.get("k700");
          }
          return s;
        }));
      }
      long r = 0;
      for (Future<Long> f : fs) r = r * 1_000_003 + f.get();
      sums.add(r);
      rounds++;
    } while (System.nanoTime() < end);
    ex.shutdown();
    System.out.println((sums.size() == 1 ? "OK" : "FAIL") + " gc checksum=" + sums.iterator().next() + " distinct=" + sums.size());
    System.err.println("gc rounds " + rounds);
  }
}
EOF
run java-version 300 java -version
run javac 900 javac Check.java
run hello 300 java -cp /tmp Check hello
run threads 900 java -cp /tmp Check threads
run gc 900 java -Xmx64m -cp /tmp Check gc 30
echo 'System.out.println("OK jshell " + (1+1))' >/tmp/j.jsh
echo '/exit' >>/tmp/j.jsh
run jshell 1200 jshell -q /tmp/j.jsh
if [ "$JVM_DIAG" = 1 ]; then
  run threads-Xint 900 java -Xint -cp /tmp Check threads
  run threads-c1 900 java -XX:TieredStopAtLevel=1 -cp /tmp Check threads
  run gc-Xint 900 java -Xint -Xmx64m -cp /tmp Check gc 30
fi
echo "--- done"
