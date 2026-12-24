/* TLS of a dlopen'd library accessed through TLS descriptors (build with
 * -mtls-dialect=gnu2): its block (big) exceeds the static surplus, so the
 * descriptors resolve dynamically: the offset from the thread pointer is
 * (address of a malloc'd block - tp), not a static negative one (ADR 0076). */
__thread long tv = 42;
__thread char tbig[1 << 18];
long tls_get(void) { return tv; }
void tls_set(long x) { tv = x; tbig[x & 0xffff] = (char)x; }
long *tls_addr(void) { return &tv; }
