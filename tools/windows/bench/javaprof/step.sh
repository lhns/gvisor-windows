#!/bin/sh
# One timed JVM step for the Java speed diagnosis (docs/results/3a-java-speed-diagnosis.md), inside the javaprof image.
# usage: step.sh NAME [VARIANT [warm]]; VARIANT sets JVM flags through JAVA_TOOL_OPTIONS (jshell's second JVM gets them
# too); warm runs an untimed java -version first, so the Sentry's text cache holds libjvm.so as in a long-lived engine.
# Prints "RESULT NAME-VARIANT <ms>" or "RESULT NAME-VARIANT fail rc=<rc> <ms>".
n=$1 v=${2:-base} w=${3:-}
[ "$w" = warm ] && java -version >/dev/null 2>&1
case $v in
  base) f= ;;
  xint) f=-Xint ;;
  c1) f=-XX:TieredStopAtLevel=1 ;;
  nocccp) f=-XX:-UseCompressedClassPointers ;;
  xshareoff) f=-Xshare:off ;;
  cc32m) f=-XX:ReservedCodeCacheSize=32m ;;
  cpu1) f=-XX:ActiveProcessorCount=1 ;;
  serial) f='-XX:+UseSerialGC -XX:CICompilerCount=2' ;;
  *) echo "RESULT $n-$v fail unknown-variant"; exit 0 ;;
esac
[ -n "$f" ] && export JAVA_TOOL_OPTIONS="$f"
mkdir -p /tmp/o
case $n in
  version) set -- java -version ;;
  javac) set -- javac -d /tmp/o /jp/B.java ;;
  javacheck) set -- javac -d /tmp/o /jp/Check.java ;;
  run) set -- java -cp /jp B ;;
  threads) set -- java -cp /jp Check threads ;;
  jshell) set -- jshell -q /jp/j.jsh ;;
  *) echo "RESULT $n-$v fail unknown-step"; exit 0 ;;
esac
t0=$(date +%s%N)
timeout -s KILL 400 "$@" >/tmp/out 2>&1
rc=$?
t1=$(date +%s%N)
ms=$(( (t1 - t0) / 1000000 ))
tail -n 4 /tmp/out | sed 's/^/OUT /'
if grep -q 'Failed remote launch' /tmp/out; then echo "NOTE $n-$v Failed remote launch"; fi
if [ $rc -eq 0 ]; then echo "RESULT $n-$v $ms"; else echo "RESULT $n-$v fail rc=$rc $ms"; fi
