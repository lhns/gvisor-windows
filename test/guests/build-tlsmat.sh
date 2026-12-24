#!/bin/sh
# Builds tlsmat (ADR 0076) in the current container: tlsmat_$1 and lib/tlsmat/$1/libtlsdyn.so under OUTDIR,
# the library with TLS descriptors (-mtls-dialect=gnu2). Usage: build-tlsmat.sh NAME OUTDIR [extra flags for tlsmat]
set -e
N=$1; O=$2; shift 2; G=test/guests
mkdir -p $O/lib/tlsmat/$N
gcc -O1 -shared -fPIC -mtls-dialect=gnu2 -o $O/lib/tlsmat/$N/libtlsdyn.so $G/tlsdyn.c
gcc -O1 -pthread -DLIBPATH="\"/lib/tlsmat/$N/libtlsdyn.so\"" -o $O/tlsmat_$N $G/tlsmat.c -ldl "$@"
# The library must reach its TLS through a descriptor call and an %fs access through a register.
objdump -d $O/lib/tlsmat/$N/libtlsdyn.so | tee $O/tlsmat_$N.dis | grep -q 'call.*\*(%rax)'
grep -q '%fs:(%rax)' $O/tlsmat_$N.dis
