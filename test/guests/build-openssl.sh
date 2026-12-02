#!/bin/sh
# Alpine's OpenSSL for the openssl guest check (runsctest openssl, results 3n), run on
# the Linux runner: ld-musl, libcrypto, libssl, openssl, fixed keys and data, and the
# answers of one round of openssl-kat.sh. Usage: build-openssl.sh OUTDIR
set -e
O=$1/ossl; mkdir -p $O
cp test/guests/openssl-kat.sh $O/kat.sh; cp test/guests/textcmp.c test/guests/muslcxx.cpp test/guests/fdegaps.py $O/
docker run --rm -v "$(cd $O && pwd):/k" alpine:3.20 sh -ec '
  apk add -q openssl openssl-dev gcc g++ musl-dev python3
  gcc -O1 -o /k/textcmp /k/textcmp.c -lcrypto && rm /k/textcmp.c
  python3 /k/fdegaps.py /usr/lib/libcrypto.so.3 >/k/gaps.txt
  # A static musl program with C++ in it: FDEs for the C++ part, none for musl (muslcxx.cpp).
  g++ -static -O1 -Wl,--eh-frame-hdr -o /k/muslcxx /k/muslcxx.cpp -pthread && rm /k/muslcxx.cpp
  echo "muslcxx gaps (largest): $(python3 /k/fdegaps.py /k/muslcxx | while read a b o; do echo $((0x$b-0x$a)); done | sort -n | tail -3 | xargs)" || true
  rm /k/fdegaps.py
  for f in /lib/ld-musl-x86_64.so.1 $(ldd /usr/bin/openssl | grep -o "/[^ ]*\.so[^ ]*"); do cp -L $f /k/; done
  cp /usr/bin/openssl /etc/ssl/openssl.cnf /k/
  cd /k
  head -c 1048576 /dev/urandom >data
  for c in x25519 p256 p384; do
    case $c in x25519) a="-algorithm X25519";; p256) a="-algorithm EC -pkeyopt ec_paramgen_curve:P-256";; p384) a="-algorithm EC -pkeyopt ec_paramgen_curve:P-384";; esac
    for s in a b; do openssl genpkey $a -out $c-$s.pem; openssl pkey -in $c-$s.pem -pubout -out $c-$s.pub; done
  done
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.pem
  openssl pkey -in rsa.pem -pubout -out rsa.pub
  openssl dgst -sha256 -sign rsa.pem -out rsa.sig data
  openssl dgst -sha256 -sign p256-a.pem -out ecdsa.sig data
  for i in 0 1 2 3 4 5 6 7 8 9; do
    head -c $((1000+i)) data >m$i
    openssl dgst -sha256 -sign p256-a.pem -out m$i.p256 m$i
    openssl dgst -sha384 -sign p384-a.pem -out m$i.p384 m$i
    openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sign rsa.pem -out m$i.pss m$i
  done
  openssl req -new -x509 -key rsa.pem -subj /CN=kat -days 36500 -out cert.pem
  sh /k/kat.sh /k 1 >/k/expected.txt
  chmod -R a+rX /k
  cat /k/expected.txt
  ls -l /k
'
