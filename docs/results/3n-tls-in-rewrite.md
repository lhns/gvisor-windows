# 3n: TLS from containers in the rewrite modes

Verdict: HTTPS from Alpine containers failed in the rewrite modes because winstub patched OpenSSL's constant tables, which OpenSSL keeps inside `.text`. The rewrite modes corrupted 347 bytes and native mode 19. A P-256 signature check then failed for some signatures (curl: `SSL routines::bad signature`), and ChaCha20 gave wrong output. This is not a regression: runsc from the v0.5.0 pin and from the two later pins fails the same way, and HTTPS had never been reached before the DNS fix in 2029983f3. Sites between a file's FDEs whose surroundings look like data are now left unpatched (ADR 0042). TLS passes 5 of 5 tries in all three modes, and the tables match the file.

Node: `platform-scan-patches-tables-in-text`. Branch `tls-rewrite-fix`.

## Symptom
podman-portable isolation-probes run 46932300820 (runsc 2029983f3): `curl https://mirror.gcr.io/v2/` returned 401 in native mode. It failed with rc=35 in rewrite and in one of two tries in rewrite-fxsave. DNS and raw TCP worked everywhere. In gvisor-windows, podman-windows run 46936898181 reproduced it with curlimages/curl:8.10.1 (OpenSSL 3.3.2): rewrite 0/5 on the default network and 1/5 with `--network host`, rewrite-fxsave 2/5 and 3/5, native 5/5 on both. The host network fails too, so the network path is not involved.

## Cause
- Plain runsc with Alpine 3.22's OpenSSL 3.5 passed every known-answer check and handshake in all modes (run 46937045095). With Alpine 3.20's OpenSSL 3.3, the libcrypto that curlimages/curl uses, P-256 checks of 3 of 10 fixed signatures failed and `enc -chacha20` was wrong in both rewrite legs, the same lines in every round. Native mode passed (run 46938336956).
- OpenSSL 3.3 keeps the ecp_nistz256 precomputed table (150 KB, vaddr 0x101cc5 to 0x127100) and the ChaCha20 constants in `.text`. OpenSSL 3.5 moved them to `.rodata`. A disassembler's linear sweep over libcrypto 3.3 finds 64 byte runs there that decode as %fs instructions and one that decodes as `syscall` (0x106e2b). ADR 0029 does not cover them, because `.text` is an executable section.
- textcmp (below) measured the damage: with runsc 2029983f3 (run 46943816284), 347 bytes of libcrypto's `.text` outside its FDEs differ from the file in rewrite and rewrite-fxsave. In native mode 19 bytes differ: the syscall window at 0x106e25. The flakiness was not a timing effect. Each handshake signs different data and reads different table entries.
- Bisect, rewrite leg, runsc built from each pin: b42da9ca2 (46940554034), 45b330f1a (46940562184) and the v0.5.0 pin 09d5132a0 (46940570646) all fail like 2029983f3. The bug dates from the rewrite mode itself (ADR 0020). Earlier isolation probes all stopped at DNS (curl rc=6), so they never reached TLS.

## Fix (ADR 0042)
- mm reads `.eh_frame_hdr` and the FDEs at each executable mmap (`elfdata.Analyze`, cached per file, 4 MiB read cap). The parts of executable sections that no FDE covers, except padding and gaps under 16 bytes, go to winstub with the mapping. In libcrypto 3.3, FDEs cover all 3115 real %fs sites and none of the 64 false ones.
- A syscall or %fs site in such a gap stays untouched only if both sides, within 128 bytes, hold at least 2 instructions compiled code does not have (`looksLikeData`, scan.go). These are undecodable bytes, invalid opcodes, port I/O, cli/sti, iret, far branches and `00 00`. The first version left every site in a gap alone. glibc's clone3 child (`mov $435,%eax; syscall`, after the end of its CFI) then stayed unpatched, and the tripwire stopped the engine (run 46947162295). Static musl code, which has no FDEs, would have hit the same problem. Measured with capstone, all 506 real syscalls outside FDEs in musl's ld-musl and Debian 12's libc classify as code, and all 229 sites in libcrypto 3.3's gaps classify as data. `00 00` became a sign of data after ChaCha20's constants ("expand 32-byte k" and zero words) were still patched at 0xa6185.
- A real %fs instruction left unpatched faults (base 0) and the debugger runs it (`fsFault`).
- Off for Go binaries, unusual encodings, FDE coverage under half and static executables without `.eh_frame_hdr`. Each reason is counted (`elfdata: FDE rule off: ...`). `WINSTUB_FDERULE=0` turns the rule off.

## Tests
- runsctest `openssl` (windows-runsc, required): Alpine 3.20's OpenSSL 3.3, 20 rounds of known answers recorded on Linux. It covers digests, AES and ChaCha20, GMAC/CMAC/HMAC/Poly1305, X25519/P-256/P-384 derive, RSA, P-256/P-384/PSS checks of 10 signatures made on Linux, loopback TLS 1.3/1.2 handshakes, and `textgaps` (textcmp: libcrypto's `.text` outside its FDEs as the process reads it equals the file). Before the fix it failed in all three legs. After it passes 20/20 in all legs.
- runsctest `texttable` (a random table in `.text` holding `b8 3c 00 00 00 0f 05` and %fs look-alikes, compared with a `.rodata` copy), `muslcxx` (static musl + C++, pthreads, tripwire on, a 10^6 errno loop: native 2 ms, rewrite 5 ms, rewrite-fxsave 4 ms) and `clone3` (50 pthread_create on Debian 12 glibc).
- winstub: TestFSUnsureSites, TestFSUnsureCache, TestFSUnsureSeams (pieces mapped in reverse), TestFSUnsureFault (also after a partial unmap), TestFSUnsureELF, TestLooksLikeData, FuzzFSUnsure, FuzzLooksLikeData.
- podman-windows: `TLS PASS` (curl to mirror.gcr.io, 5 tries each on the default and the host network) is required.

## Runs (head 79aad74471)
- windows-platform 46960257454 and windows-runsc 46960265495 passed, the latter with openssl 20/20 plus texttable, muslcxx and clone3 in all three legs. windows-sentry-guests 46962552050, windows-fs 46962557904 and podman-windows 46962564574 (all steps, TLS 5/5 and 5/5 in every mode) passed too.
- Speed: windows-profile 46962572766 (appspeed and pgstart) ran on an AMD EPYC 9V74 runner. Baseline 46932294552 on `windows` ran on an Intel 8573C. pgstart, container start to pg_isready (n=14): native 6.45 to 5.88 s, rewrite 7.53 to 6.92 s, rewrite-fxsave 7.66 to 6.98 s. The rewrite/native ratio held at 1.17 to 1.18, so it did not regress. appspeed's postgres "first starts after the pull" rows (n=3) fail their 3x bar in all three modes. The fxsave first start (11.30 s) is noisy, and pgstart's first 3 of each round do not show it (10.09 s against 11.05 s before). The v0.3.0 column fails Java, as v0.3.0 does. Repeat: 46991757823.

## Open
- The decoder is not resynced at FDE starts. Decoding inside a gap can run past the start of the next function, as before.
- A table next to the edge of a mapped piece, or one with little odd content around a site, is still patched. Both were already the case before this fix.
