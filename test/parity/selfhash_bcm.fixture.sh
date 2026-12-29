#!/usr/bin/env bash
# Builds, into OUTDIR (run on the host by run.sh and the windows-android
# workflow), the inputs of selfhash_bcm.c: libfakebcm.so, a BoringCrypto-shaped
# library, selfhash_main, a dynamic program that loads it, and bad/libfakebcm.so,
# the library with a changed byte in its module.
set -euo pipefail
OUT=$(realpath -m "$1"); mkdir -p "$OUT/bad"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

cat > "$W/fakebcm.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

/* The module's read-only data: the SHA-256 constants and the HMAC key (64 zero
   bytes), one object between the exported labels. */
struct bcm_ro {
  uint32_t k[64];
  uint8_t key[64];
};
__attribute__((visibility("hidden"), used)) const struct bcm_ro kBcmRo = {
    {0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
     0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
     0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
     0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
     0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
     0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
     0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
     0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2},
    {0}};
__asm__(".globl BORINGSSL_bcm_rodata_start\n.set BORINGSSL_bcm_rodata_start, kBcmRo\n"
        ".globl BORINGSSL_bcm_rodata_end\n.set BORINGSSL_bcm_rodata_end, kBcmRo+320\n");

/* The module's code, between the exported labels (in source order). */
__asm__(".text\n.globl BORINGSSL_bcm_text_start\nBORINGSSL_bcm_text_start:\n");

typedef struct {
  uint32_t st[8];
  uint8_t buf[64];
  size_t n;
  uint64_t total;
} sha_t;

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha_block(uint32_t st[8], const uint8_t* p) {
  uint32_t w[64], a, b, c, d, e, f, g, h, t1, t2;
  int i;
  for (i = 0; i < 16; i++)
    w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
  for (; i < 64; i++) {
    uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  a = st[0]; b = st[1]; c = st[2]; d = st[3]; e = st[4]; f = st[5]; g = st[6]; h = st[7];
  for (i = 0; i < 64; i++) {
    t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + kBcmRo.k[i] + w[i];
    t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

static void sha_init(sha_t* s) {
  static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  int i;
  for (i = 0; i < 8; i++) s->st[i] = iv[i];
  s->n = 0;
  s->total = 0;
}

static void sha_update(sha_t* s, const uint8_t* p, size_t len) {
  size_t i;
  for (i = 0; i < len; i++) {
    s->buf[s->n++] = p[i];
    if (s->n == 64) {
      sha_block(s->st, s->buf);
      s->n = 0;
    }
  }
  s->total += len;
}

static void sha_final(sha_t* s, uint8_t out[32]) {
  uint64_t bits = s->total * 8;
  uint8_t pad = 0x80, zero = 0, len[8];
  int i;
  sha_update(s, &pad, 1);
  while (s->n != 56) sha_update(s, &zero, 1);
  for (i = 0; i < 8; i++) len[i] = (uint8_t)(bits >> (56 - 8 * i));
  sha_update(s, len, 8);
  for (i = 0; i < 8; i++) {
    out[4 * i] = (uint8_t)(s->st[i] >> 24);
    out[4 * i + 1] = (uint8_t)(s->st[i] >> 16);
    out[4 * i + 2] = (uint8_t)(s->st[i] >> 8);
    out[4 * i + 3] = (uint8_t)s->st[i];
  }
}

static void sha_u64(sha_t* s, uint64_t v) {
  uint8_t b[8];
  int i;
  for (i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (8 * i));
  sha_update(s, b, 8);
}

/* HMAC-SHA256 (key: the 64 bytes in the module's rodata) of
   le64(tl) || text || le64(rl) || rodata, as BoringCrypto's module hash. */
static void bcm_hmac(const uint8_t* text, size_t tl, const uint8_t* ro, size_t rl, uint8_t out[32]) {
  uint8_t pad[64], inner[32];
  sha_t s;
  int i;
  for (i = 0; i < 64; i++) pad[i] = kBcmRo.key[i] ^ 0x36;
  sha_init(&s);
  sha_update(&s, pad, 64);
  sha_u64(&s, tl);
  sha_update(&s, text, tl);
  sha_u64(&s, rl);
  sha_update(&s, ro, rl);
  sha_final(&s, inner);
  for (i = 0; i < 64; i++) pad[i] = kBcmRo.key[i] ^ 0x5c;
  sha_init(&s);
  sha_update(&s, pad, 64);
  sha_update(&s, inner, 32);
  sha_final(&s, out);
}

__asm__(".text\n.globl BORINGSSL_bcm_text_end\nBORINGSSL_bcm_text_end:\n");

extern const uint8_t BORINGSSL_bcm_text_start[], BORINGSSL_bcm_text_end[];
extern const uint8_t BORINGSSL_bcm_rodata_start[], BORINGSSL_bcm_rodata_end[];

/* The expected HMAC: the fixture replaces this placeholder after linking. */
__attribute__((used)) const uint8_t kExpected[32] = "FAKEBCM-EXPECTED-HASH-PLACEHOLDR";

__attribute__((constructor)) static void integrity_test(void) {
  uint8_t sum[32];
  bcm_hmac(BORINGSSL_bcm_text_start, BORINGSSL_bcm_text_end - BORINGSSL_bcm_text_start,
           BORINGSSL_bcm_rodata_start, BORINGSSL_bcm_rodata_end - BORINGSSL_bcm_rodata_start, sum);
  if (memcmp(sum, kExpected, 32) != 0) {
    static const char m[] = "FIPS integrity test failed\n";
    write(2, m, sizeof m - 1);
    _exit(1);
  }
}

int fakebcm_ok(void) { return 1; }
EOF

cat > "$W/main.c" <<'EOF'
int fakebcm_ok(void);
int main(void) { return fakebcm_ok() ? 0 : 3; }
EOF

gcc -O1 -fPIC -shared -fstack-protector-all -fno-toplevel-reorder -fcf-protection=none \
  -Wl,-soname,libfakebcm.so -o "$W/libfakebcm.so" "$W/fakebcm.c"
gcc -O1 -o "$OUT/selfhash_main" "$W/main.c" -L"$W" -Wl,--no-as-needed -lfakebcm -Wl,-rpath,'$ORIGIN'

# The expected value and the bad copy, from the built file.
python3 - "$W/libfakebcm.so" "$OUT/libfakebcm.so" "$OUT/bad/libfakebcm.so" <<'PY'
import hashlib, hmac, struct, sys
src, good, bad = sys.argv[1:4]
b = bytearray(open(src, "rb").read())
shoff = struct.unpack_from("<Q", b, 40)[0]
phoff = struct.unpack_from("<Q", b, 32)[0]
phentsize, phnum, shentsize, shnum = struct.unpack_from("<HHHH", b, 54)
loads = []
for i in range(phnum):
    p = phoff + i * phentsize
    typ, flags = struct.unpack_from("<II", b, p)
    off, va, _, filesz = struct.unpack_from("<QQQQ", b, p + 8)
    if typ == 1:
        loads.append((va, off, filesz))
def off_of(va):
    for lo, off, sz in loads:
        if lo <= va < lo + sz:
            return off + va - lo
    raise SystemExit("no segment at %#x" % va)
secs = [struct.unpack_from("<IIQQQQII", b, shoff + i * shentsize) for i in range(shnum)]
dynsym = next(s for s in secs if s[1] == 11)
strtab = secs[dynsym[6]]
syms = {}
for i in range(dynsym[5] // 24):
    name, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", b, dynsym[4] + 24 * i)
    if shndx:
        end = b.index(b"\0", strtab[4] + name)
        syms[bytes(b[strtab[4] + name:end]).decode()] = value
ts, te = syms["BORINGSSL_bcm_text_start"], syms["BORINGSSL_bcm_text_end"]
rs, re_ = syms["BORINGSSL_bcm_rodata_start"], syms["BORINGSSL_bcm_rodata_end"]
text = bytes(b[off_of(ts):off_of(ts) + te - ts])
ro = bytes(b[off_of(rs):off_of(rs) + re_ - rs])
msg = struct.pack("<Q", len(text)) + text + struct.pack("<Q", len(ro)) + ro
mac = hmac.new(bytes(64), msg, hashlib.sha256).digest()
ph = b"FAKEBCM-EXPECTED-HASH-PLACEHOLDR"
assert len(ph) == 32 and b.count(ph) == 1, "placeholder"
b = bytearray(bytes(b).replace(ph, mac))
open(good, "wb").write(b)
b[off_of(rs) + 8] ^= 1          # a constant of the module's rodata
open(bad, "wb").write(b)
print("fakebcm: module text %d bytes, rodata %d bytes, hmac %s" % (len(text), len(ro), mac.hex()))
PY
chmod 0755 "$OUT/libfakebcm.so" "$OUT/bad/libfakebcm.so"

# The module must have %fs sites to be patched, and no syscall instruction.
python3 - "$OUT/libfakebcm.so" <<'PY'
import re, subprocess, sys
path = sys.argv[1]
dyn = subprocess.run(["nm", "-D", path], check=True, capture_output=True, text=True).stdout
at = {l.split()[2]: int(l.split()[0], 16) for l in dyn.splitlines() if len(l.split()) == 3}
lo, hi = at["BORINGSSL_bcm_text_start"], at["BORINGSSL_bcm_text_end"]
dis = subprocess.run(["objdump", "-d", "--no-show-raw-insn", path], check=True, capture_output=True, text=True).stdout
fs = sys_ = 0
for l in dis.splitlines():
    m = re.match(r"\s+([0-9a-f]+):\t(.*)", l)
    if m and lo <= int(m.group(1), 16) < hi:
        fs += "%fs:0x28" in m.group(2)
        sys_ += m.group(2).split()[0] == "syscall"
print("fakebcm: %d %%fs:0x28 sites, %d syscall instructions in the module" % (fs, sys_))
assert fs > 0 and sys_ == 0
PY
