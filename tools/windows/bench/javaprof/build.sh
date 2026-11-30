#!/usr/bin/env bash
# Builds the javaprof image (eclipse-temurin:21-jdk plus /jp: the sources of tools/windows/bench/apps/java.sh, compiled,
# and step.sh) as a docker image "javaprof" and as an erofs root for runsc.exe. Usage: build.sh <out dir> (Ubuntu runner).
set -euo pipefail
out=$1 here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out" /tmp/jpctx/jp
sudo apt-get update -qq && sudo apt-get install -y -qq erofs-utils
# The sources come from java.sh (one copy): B.java between <<'JAVA' and JAVA, Check.java between <<'EOF' and EOF.
sed -n "/<<'JAVA'/,/^JAVA\$/p" "$here/../apps/java.sh" | sed '1d;$d' > /tmp/jpctx/jp/B.java
sed -n "/<<'EOF'/,/^EOF\$/p" "$here/../apps/java.sh" | sed '1d;$d' > /tmp/jpctx/jp/Check.java
cp "$here/step.sh" "$here/j.jsh" /tmp/jpctx/jp/
printf 'FROM eclipse-temurin:21-jdk\nCOPY jp /jp\nRUN javac -d /jp /jp/B.java /jp/Check.java\n' > /tmp/jpctx/Dockerfile
docker build -q -t javaprof /tmp/jpctx
c=$(docker create javaprof sh)
sudo rm -rf /tmp/jroot && mkdir /tmp/jroot
docker export "$c" | sudo tar -x -C /tmp/jroot --numeric-owner --same-owner -p
docker rm "$c" >/dev/null
sudo mkdir -p /tmp/jroot/proc /tmp/jroot/sys /tmp/jroot/dev /tmp/jroot/tmp /tmp/jroot/run
sudo mkfs.erofs -b 4096 -T 0 "$out/javaprof.erofs" /tmp/jroot >/dev/null
ls -l "$out/javaprof.erofs"
