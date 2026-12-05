# 0046. The decoder restarts at function starts, and tables at piece edges are judged with what is known beyond the edge

- Status: Proposed (worker, 2026-12-04, on the evidence of results 3v; the number is provisional until the coordinator assigns it)
- Date: 2026-12-04
- Extends: ADR 0042 (data between a file's FDEs is not patched). Its decision stands; this changes how its test is applied at the edges.

## Context
ADR 0042 left two holes open (results 3n, Open):
- The sweep decodes a range no FDE covers linearly. A table's last bytes can decode as a long instruction (`48 b8` takes 10 bytes) that runs past the end of the range, which is the start of the next function, and swallows its first instructions. A real `mov $nr,%eax; syscall` or %fs load there is then not found, not patched, and a real syscall enters the NT kernel.
- Text is mapped in pieces (pmas). `looksLikeData` clipped a site's neighbourhood to its piece, so a table site within 128 bytes of a piece edge had a short side with too few odd instructions, counted as code and was patched. An %fs instruction split by the end of a piece got its first byte turned into int3, also in a table.

## Decision
- **Restart at function starts.** The end of each unsure range that lies inside the buffer is a forced instruction boundary. The decoder drops an instruction that runs over one and goes on at the boundary. This holds in the chunked sweep, the serial join, the scan cache key and the seam re-decode (reseam). An end that is only the end of the piece is no boundary.
- **Piece edges.** A range that reaches the start or the end of its piece may go on in the next piece, so that side is cut. The original bytes of the neighbouring piece are used when the address space has them: the tail of the piece below (already at the start of the patch buffer) and the kept head of the piece above, if it was mapped first. A cut side still shorter than 128 bytes needs 1 odd instruction instead of 2 for a syscall, and none for an %fs instruction. ADR 0042 measured real code with no odd instruction on at least one side, so the bar of 1 keeps that property, and an unpatched real %fs instruction still runs, through the debugger (`fsFault`). With both sides cut and short there is no evidence, and the site counts as code. A range that really starts or ends at the edge looks the same, and is treated as cut.
- **Split %fs instructions** whose first byte is in an unsure range are left as they are, without int3. If one is real, it faults and `fsFault` runs it, reading across the two pieces.

## Consequences
- The swallowed syscall and %fs load at a function start are patched (`TestFSUnsureResync`). A table across a piece seam keeps its bytes in both mapping orders and from the text cache (`TestFSUnsurePieceEdge`).
- Residuals: a `0f 05` pair split across a piece seam is still patched (`0b`), as before. FDE starts after gaps that elfdata drops (under 16 bytes, or only padding) are no boundaries. A cut side's bar of 1 is a weaker margin than 2. A real %fs instruction near a cut edge with data-like bytes on its full side runs through the debugger.
- A guest can place an FDE start in the middle of an instruction to drop a real syscall from the sweep. It then runs unpatched and the tripwire ends the process, the trust level of ADR 0042.
