# 0089. Function starts from .gnu_debugdata, with a vendored xz decoder

- Status: Accepted (owner, 2027-01-01)
- Date: 2027-01-01

## Context
- winstub finds guest %gs instructions by a linear decode of mapped text (ADR 0086). Zero padding before an aligned
  entry with an odd byte count decodes in step as `00 65 ..`: the last zero swallows the 0x65 of a real %gs load, the
  load stays unrewritten and reads the Windows TEB. ART's nterp handlers (128-byte blocks, zero filled) do this:
  zygote dies at libart nterp_op_instance_of (boot 53098861452, node platform-gs-zero-pad-swallow).
- Static count over the 1,353 x86-64 ELFs of redroid 15.0.0_64only-250627 with the real scanner (bcount-probe
  53172986733; 755,188 sites today): restarting the decode at .dynsym/.symtab symbols, FDE starts or an nterp stride
  recovers nothing (libart exports no handler symbols, has no .symtab, one FDE covers all of nterp). The function
  symbols in .gnu_debugdata (Android's mini debug info: an xz-compressed ELF with a .symtab; 1,319 of the 1,353 files
  carry it) recover all of them: 4 real sites (libart 0x201780 instance_of and 0x200e00 move_exception, 2 more), 0
  data look-alikes, 0 sites lost.
- Go's standard library has no xz decoder.

## Decision
- Vendor github.com/ulikunitz/xz (pure Go, BSD-3-Clause; the latest release, pinned in go.mod) and use it only to
  decompress .gnu_debugdata.
- elfdata reads the sized FUNC symbols of that .symtab that lie in executable sections. For each start, the run of
  0x00 bytes right before it, within [end of the previous symbol, start), is padding (the symbols are sized) and
  becomes a data range, like the oat gaps (ADR 0086): the scanner masks it, decoding restarts exactly at the start, and
  those bytes are never patched. Starts padded with int3 or nops give no range. The ranges travel in the file's
  TextData (cached per file identity in mm's byte-bounded text-data cache, memoized per piece); winstub is unchanged.
- Pre-filter: the swallow `00 65` needs an odd zero fill after code that does not fall through, ending at a 16-aligned
  function entry. Before the section is read or decompressed, the executable sections are streamed once (one buffer, no
  cache) for a 0x65 byte at a 16-aligned address, preceded by 1, 3, ..., 127 zero bytes, preceded by ret, int3, ud2,
  `jmp rel8`, `jmp rel32` or `jmp *%reg`. A file without one is skipped (counted as "elfdata: debugdata skipped, no
  candidate"); a file with one is scanned as before. A false match costs time, never correctness; when it cannot tell
  (read error, over the read cap, a candidate at a section start) the file is parsed.
- An ART oat file gets its exact gaps from OatGaps (ADR 0086); DebugGaps is not run on it (not counted separately).
- Symbols may overlap (clang CFI jump table entries carry the size of the rest of the table; labels and .cold parts nest
  in functions; 123 of 1,477 image files). A gap is taken only after the maximum end of all earlier symbols, so an overlap
  never makes a gap cover code, and the file is not rejected for it.
- Fallback: any failure (no section, xz error, a malformed ELF, a size or time cap) leaves the file as today's scan,
  counted as "elfdata: debugdata rejected, <reason>".

## Consequences
- One new dependency in the Sentry, used by one function on untrusted guest files: the decompressed size is capped
  and the decoder runs on data the guest mapped executable, like the other elfdata readers.
- Cost: xz ~7.6 ms plus parse ~3.3 ms for libart, ~28 ms for the boot image plus libart (Python figures from the
  probe; the Go build measures its own, "elfdata: debugdata parsed" with time). Paid once per file identity; the
  filtered starts are a few per file.
- Other swallow shapes in code without mini debug info stay as today (counted by the existing resync keys).
