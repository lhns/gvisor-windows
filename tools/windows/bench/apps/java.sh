# eclipse-temurin:21-jdk: JVM start, javac of a small program, and its run (8 threads of LongStream sums + 2M HashMap ops)
mkdir -p /tmp/j && cat >/tmp/j/B.java <<'JAVA'
import java.util.*;
import java.util.stream.*;
public class B {
  public static void main(String[] a) throws Exception {
    long[] r = new long[8];
    Thread[] t = new Thread[8];
    for (int i = 0; i < 8; i++) { final int k = i; t[i] = new Thread(() -> r[k] = LongStream.range(k * 20_000_000L, (k + 1) * 20_000_000L).sum()); t[i].start(); }
    long s = 0; for (int i = 0; i < 8; i++) { t[i].join(); s += r[i]; }
    HashMap<Integer, Integer> m = new HashMap<>();
    for (int i = 0; i < 2_000_000; i++) m.merge(i & 0xFFFF, i, Integer::sum);
    System.out.println(s + " " + m.size());
  }
}
JAVA
echo "DIAG libjli sha256 $(sha256sum /opt/java/openjdk/lib/libjli.so 2>&1)"
echo "DIAG java -version: $(java -version 2>&1 | head -n 3 | tr '\n' '|')"
echo "DIAG javac -version: $(javac -version 2>&1 | head -n 3 | tr '\n' '|')"
echo "DIAG jvm flags: $(java -XX:+PrintFlagsFinal -version 2>/dev/null | grep -E ' (UseSerialGC|UseG1GC|UseParallelGC|MaxHeapSize|InitialHeapSize|ParallelGCThreads|ConcGCThreads|ActiveProcessorCount|G1HeapRegionSize) ' | awk '{print $2"="$4}' | tr '\n' ' ')"
echo "DIAG meminfo: $(grep -E '^(MemTotal|MemAvailable)' /proc/meminfo | tr -s ' \n' ' ')"
timeit java_version timeout -s KILL 180 java -version
timeit javac timeout -s KILL 400 javac -d /tmp/j /tmp/j/B.java
timeit java_run timeout -s KILL 400 java -cp /tmp/j B
# Stage 2 Java steps (results 2y; Check.java copied from tools/windows/podman/java-check.sh): javac, 8 threads, 30 s of GC, jshell
mkdir -p /tmp/jc && cat >/tmp/jc/Check.java <<'EOF'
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
timeit javac_check timeout -s KILL 400 javac -d /tmp/jc /tmp/jc/Check.java
timeit java_threads timeout -s KILL 400 java -cp /tmp/jc Check threads
timeit java_gc30 timeout -s KILL 400 java -Xmx64m -cp /tmp/jc Check gc 30
printf 'System.out.println("OK jshell " + (1+1))
/exit
' >/tmp/j.jsh
timeit jshell timeout -s KILL 400 jshell -q /tmp/j.jsh
if grep -q 'Failed remote launch' /tmp/o.jshell; then echo "RESULT jshell_remote_timeout 1"; else echo "RESULT jshell_remote_timeout 0"; fi
