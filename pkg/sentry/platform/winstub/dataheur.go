// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build amd64

package winstub

import (
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"
)

// dataWindow is how far around a site looksLikeData looks.
const dataWindow = 128

// badInsn reports whether a decoded instruction (or a byte that decodes as none)
// is one that compiled user code practically never holds: a byte invalid in 64-bit
// mode, port I/O, cli/sti, iret, far calls, jumps and returns, xlat, enter, and
// `add %al,(%rax)` (00 00: the zero words of a table of small numbers, as in
// ChaCha20's constants next to its "expand 32-byte k").
// int3, hlt, ud2 and nops are padding and do not count.
func badInsn(code []byte, x ins, ok bool) bool {
	if !ok {
		return true
	}
	if x.n == 2 && x.op == x86asm.ADD && code[x.off] == 0 && code[x.off+1] == 0 {
		return true
	}
	switch x.op {
	case x86asm.IN, x86asm.OUT, x86asm.INSB, x86asm.INSW, x86asm.INSD, x86asm.OUTSB, x86asm.OUTSW, x86asm.OUTSD,
		x86asm.CLI, x86asm.STI, x86asm.IRET, x86asm.IRETD, x86asm.IRETQ,
		x86asm.LCALL, x86asm.LJMP, x86asm.LRET, x86asm.XLATB, x86asm.ENTER:
		return true
	}
	return false
}

// badBefore counts the bad instructions that start in [from,to), decoding linearly
// from from. A byte that fails to decode only counts if a whole instruction would
// have fitted in the buffer (code is the whole buffer: the end of it says nothing).
func badBefore(code []byte, from, to int) (bad int) {
	for off := from; off < to; {
		x, next, ok := step(code, off)
		if !ok && off+15 > len(code) {
			break
		}
		if badInsn(code, x, ok) {
			bad++
		}
		off = next
	}
	return bad
}

// looksLikeData reports whether the bytes around the site [siteOff,siteEnd) look
// like a data table (OpenSSL's P-256 table in .text) rather than code: at least 2
// bad instructions (badInsn) in the decoded 128 bytes before it and 2 in those
// after it. The neighbourhood is clipped to [lo,hi), the range of code no FDE
// covers that holds the site, and to the buffer. Real code has none on at least one
// side (measured over every uncovered syscall of musl's and Debian's libc: 506 sites),
// random bytes have 2 on both sides at 99.7% of the offsets. A side with fewer
// instructions has fewer bad ones and the site counts as code: wrongly patching a
// table byte is the risk the test is there to avoid, but unpatched real code dies on
// the tripwire. (dataAround judges a side that is short only because the range goes
// on in another piece.)
func looksLikeData(code []byte, lo, hi, siteOff, siteEnd int) bool {
	return dataAround(code, lo, hi, siteOff, siteEnd, false, false, false)
}

// dataAround is looksLikeData for a range [lo,hi) that may go on in the piece of
// text below (cutLo) or above (cutHi): the bytes there are not in code, or only
// some. A cut side with at least dataWindow bytes is a full side. A cut side with
// fewer cannot hold the 2 bad instructions the full rule asks for, so it needs 1
// for a syscall: ADR 0042 measured real code with no bad instruction on at least
// one side, so one on the cut side keeps that property and the other side still
// needs 2. An %fs instruction needs none there: an unpatched real one faults and
// fsFault runs it (native mode never patches %fs), only slower, while an unpatched
// real syscall is wrong. With both sides cut and short there is no evidence: code.
func dataAround(code []byte, lo, hi, siteOff, siteEnd int, cutLo, cutHi, fs bool) bool {
	lo, hi = max(lo, 0), min(hi, len(code))
	if siteOff < lo || siteEnd > hi || siteOff >= siteEnd {
		return false
	}
	shortLo := cutLo && siteOff-lo < dataWindow
	shortHi := cutHi && hi-siteEnd < dataWindow
	if shortLo && shortHi {
		return false
	}
	need := func(short bool) int {
		switch {
		case !short:
			return 2
		case fs:
			return 0
		}
		return 1
	}
	if n := need(shortLo); n > 0 && badBefore(code, max(lo, siteOff-dataWindow), siteOff) < n {
		return false
	}
	n := need(shortHi)
	return n == 0 || badBefore(code, siteEnd, min(hi, siteEnd+dataWindow)) >= n
}
