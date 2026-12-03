#!/bin/sh
# Known-answer checks of Alpine's OpenSSL (hand-written asm with data tables in .text,
# CPUID dispatch), N rounds; the guests job records one round on Linux as the answer.
# Usage: openssl-kat.sh DIR N|net [OPENSSL_ia32cap] (net: 5 handshakes with 1.1.1.1 and mirror.gcr.io). DIR holds ld-musl, the libraries,
# openssl, the keys and the data (test/guests/build-openssl.sh).
D=$1; N=$2
[ -n "$3" ] && export OPENSSL_ia32cap=$3
export OPENSSL_CONF=$D/openssl.cnf
o() { timeout 60 $D/ld-musl-x86_64.so.1 --library-path $D $D/openssl "$@"; }
h() { sha256sum | cut -c1-16; }
K=000102030405060708090a0b0c0d0e0f
round() {
  # The tables in libcrypto's .text, as the process sees them, must be the file's bytes.
  echo "textgaps $($D/ld-musl-x86_64.so.1 --library-path $D $D/textcmp $D/libcrypto.so.3 $D/gaps.txt)"
  for d in sha1 sha256 sha384 sha512 sha3-256; do echo "dgst-$d $(o dgst -$d -r $D/data | cut -c1-16)"; done
  for c in aes-128-cbc aes-256-cbc aes-128-ctr aes-256-ctr aes-128-ecb chacha20; do
    k=$K; case $c in *256*|chacha20) k=$K$K;; esac
    iv="-iv $K"; [ $c = aes-128-ecb ] && iv=
    o enc -$c -K $k $iv -nosalt -in $D/data -out /tmp/enc 2>/dev/null
    echo "enc-$c $(h </tmp/enc) dec $(o enc -d -$c -K $k $iv -nosalt -in /tmp/enc 2>/dev/null | h)"
  done
  echo "data $(h <$D/data)"
  echo "gmac $(o mac -cipher AES-128-GCM -macopt hexkey:$K -macopt hexiv:000102030405060708090a0b -in $D/data GMAC)"
  echo "gmac256 $(o mac -cipher AES-256-GCM -macopt hexkey:$K$K -macopt hexiv:000102030405060708090a0b -in $D/data GMAC)"
  echo "cmac $(o mac -cipher AES-128-CBC -macopt hexkey:$K -in $D/data CMAC)"
  echo "hmac $(o mac -digest SHA256 -macopt hexkey:$K -in $D/data HMAC)"
  echo "poly1305 $(o mac -macopt hexkey:$K$K -in $D/data Poly1305)"
  for c in x25519 p256 p384; do echo "derive-$c $(o pkeyutl -derive -inkey $D/$c-a.pem -peerkey $D/$c-b.pub | h)"; done
  echo "rsa-sign $(o dgst -sha256 -sign $D/rsa.pem $D/data | h)"
  echo "rsa-verify $(o dgst -sha256 -verify $D/rsa.pub -signature $D/rsa.sig $D/data)"
  echo "ecdsa-verify $(o dgst -sha256 -verify $D/p256-a.pub -signature $D/ecdsa.sig $D/data)"
  # Signatures made on Linux, as a server's CertificateVerify: curl failed with "bad signature".
  for m in 0 1 2 3 4 5 6 7 8 9; do
    echo "verify-$m $(o dgst -sha256 -verify $D/p256-a.pub -signature $D/m$m.p256 $D/m$m) $(o dgst -sha384 -verify $D/p384-a.pub -signature $D/m$m.p384 $D/m$m) $(o dgst -sha256 -sigopt rsa_padding_mode:pss -verify $D/rsa.pub -signature $D/m$m.pss $D/m$m)"
  done
  o dgst -sha256 -sign $D/p256-a.pem -out /tmp/sig $D/data
  echo "ecdsa-roundtrip $(o dgst -sha256 -verify $D/p256-a.pub -signature /tmp/sig $D/data)"
  # Handshakes over loopback: ECDHE, RSA signatures, the AEADs and the record layer.
  for s in tls1_3:TLS_AES_128_GCM_SHA256 tls1_3:TLS_AES_256_GCM_SHA384 tls1_3:TLS_CHACHA20_POLY1305_SHA256 tls1_2:ECDHE-RSA-AES128-GCM-SHA256 tls1_2:ECDHE-RSA-AES256-SHA384; do
    v=${s%%:*}; c=${s#*:}
    if [ $v = tls1_3 ]; then cs="-ciphersuites $c"; else cs="-cipher $c"; fi
    timeout 30 $D/ld-musl-x86_64.so.1 --library-path $D $D/openssl s_server -accept 127.0.0.1:4433 -cert $D/cert.pem -key $D/rsa.pem -naccept 1 -quiet </dev/null >/tmp/srv 2>&1 &
    t=0; until o s_client -connect 127.0.0.1:4433 -$v $cs -brief </dev/null >/tmp/cli 2>&1 || [ $t -ge 20 ]; do
      grep -q -i refused /tmp/cli || break; t=$((t+1)); sleep 0.2
    done
    grep -q '^Protocol version' /tmp/cli || { echo "tls-$c client:"; cat /tmp/cli; echo "server:"; cat /tmp/srv; } >&2
    echo "tls-$c $(grep -E '^(Protocol version|Ciphersuite):' /tmp/cli | tr '\n' ' ')"
    wait
  done
}
if [ "$N" = net ]; then
  # Handshakes with a public server (the network check of the openssl case).
  for n in 1 2 3 4 5; do
    for h in 1.1.1.1:443/one.one.one.one mirror.gcr.io:443/mirror.gcr.io; do
      o s_client -connect ${h%/*} -servername ${h#*/} -brief </dev/null >/tmp/cli 2>&1
      echo "net $n ${h#*/} rc=$? $(grep -E '^Protocol version:' /tmp/cli)"
      grep -q '^Protocol version' /tmp/cli || cat /tmp/cli >&2
    done
  done
  exit 0
fi
n=0
while [ $n -lt $N ]; do echo "round $((n+1)) $(cat /proc/uptime)" >&2; round; n=$((n+1)); done
