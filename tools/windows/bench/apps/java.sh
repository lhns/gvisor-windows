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
timeit java_version timeout -s KILL 180 java -version
timeit javac timeout -s KILL 180 javac -d /tmp/j /tmp/j/B.java
timeit java_run timeout -s KILL 180 java -cp /tmp/j B
