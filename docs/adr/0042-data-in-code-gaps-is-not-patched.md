# 0042. Data between a file's FDEs is not patched

- Status: Accepted (coordinator, 2026-12-02, on the evidence of results 3n)
- Date: 2026-12-02
- Extends: ADR 0029 (data in executable segments), from non-executable sections to the inside of executable ones. ADR 0029's decision stands.

## Context
winstub decodes every byte of an executable file mapping and patches each decoded `syscall` and, in the rewrite modes (ADR 0020), each %fs instruction. ADR 0029 keeps sections without SHF_EXECINSTR out of that. Hand-written assembly also keeps data inside `.text`. OpenSSL up to 3.4 does this with the 150 KB P-256 precomputed table and the ChaCha20 constants. In Alpine 3.20's libcrypto 3.3, byte runs there decode as %fs instructions and one as `syscall`. The patcher rewrote them: 347 bytes in the rewrite modes, 19 in native mode. P-256 signature checks then failed for some signatures, and curl in a container failed TLS with "bad signature" (results 3n). This has been so since ADR 0020; it is not a regression.

The file's `.eh_frame` describes the compiled functions and OpenSSL's assembly functions, which carry `.cfi` directives. Tables have no FDE. Gaps between FDEs alone are not enough evidence, though. Real code also lives there: glibc's clone3 child path ends its CFI before `mov $435,%eax; syscall`, and musl, built without unwind tables, has no FDEs at all. A real syscall left unpatched runs as an NT call; a real %fs instruction left unpatched costs a debug event each time it runs.

## Decision
- At an executable mmap, mm reads the file's `.eh_frame_hdr` table and FDE ranges (`pkg/sentry/mm/elfdata`). The bytes of executable sections that no FDE covers, except gaps under 16 bytes and padding, are recorded beside the ADR 0029 data ranges and passed with each mapping (`MapFileText`). The result is cached per file (device, inode, size, mtime). Reads are capped at 4 MiB.
- A syscall or %fs site in such a gap is left byte for byte as it is only when its neighbourhood looks like data. The test: at least 2 instructions within 128 bytes on each side (clipped to the gap and the mapped piece) that compiled code does not contain. These are undecodable bytes, opcodes invalid in 64-bit mode, port I/O, cli/sti, iret, far branches, and `00 00`. Every other site is patched as before. No patch window covers a site judged data, and no window of a site outside the gaps reaches into them.
- An %fs instruction left that way that is real faults in the rewrite modes, where the base is zero, and the debugger runs it (`fsFault`, as for ADR 0030).
- The rule is off for Go binaries, for files without PT_GNU_EH_FRAME or with unusual encodings, and for files whose FDEs cover less than half of their code. Each reason is counted (`elfdata: FDE rule off: <reason>`). Static executables usually have no `.eh_frame_hdr`, so the rule is off for them as well. `WINSTUB_FDERULE=0` turns the rule off, and `WINSTUB_TEXTDATA=0` turns off both this and ADR 0029.

## Consequences
- OpenSSL 3.3's tables keep the file's bytes in every mode (textcmp: 0 bytes differ), and TLS works (results 3n).
- Measured with a disassembler, all 506 real syscalls outside FDEs in musl's ld-musl and Debian 12's libc.so.6 classify as code. Of the 229 sites in libcrypto 3.3's gaps, all classify as data. It remains a heuristic. A table with too little odd content around a site is still patched, and so is one near the edge of a mapped piece, where one side is short; both are as before this ADR. Code wrapped in data-like bytes would be left unpatched.
- A guest can write FDEs and surrounding bytes to keep a syscall unpatched. That is the same trust level as ADR 0029 and ADR 0022: the syscall runs as an NT call in its own stub process, and the tripwire ends that process.
- Decoding inside a gap can run past the start of the next function. That is unchanged from before; resyncing at FDE starts is open.
