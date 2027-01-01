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

import "gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"

// Probe (probe-m6-bcount, never merge): the scanner's view for tools/windows/bcount.

// ProbeMask puts the production nops (maskData) over the ranges [lo,hi) of code.
func ProbeMask(code []byte, lo, hi int) {
	maskRange(code, lo, hi)
}

func maskRange(b []byte, lo, hi int) {
	nop := [9]byte{0x66, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0}
	i := lo
	for ; i+len(nop) <= hi; i += len(nop) {
		copy(b[i:], nop[:])
	}
	for ; i < hi; i++ {
		b[i] = 0x90
	}
}

// ProbeGSSite is a %gs site of a scan.
type ProbeGSSite struct {
	Off, N     int
	Rewritable bool // clsFS (else clsFSBad)
}

// ProbeGSSites runs the real sweep (rewrite mode: every %fs/%gs instruction) over
// code with the forced boundaries stops (sorted) and returns its %gs sites.
func ProbeGSSites(code []byte, stops []int) []ProbeGSSite {
	var out []ProbeGSSite
	for _, s := range scanTextWant(code, 0, fsAll, stops).sites {
		if !s.fs {
			continue
		}
		x := s.win[s.s]
		if hasGSPrefix(code[x.off : x.off+x.n]) {
			out = append(out, ProbeGSSite{Off: x.off, N: x.n, Rewritable: x.cls == clsFS})
		}
	}
	return out
}

// ProbeInsn is what step decodes at an offset.
type ProbeInsn struct {
	N          int
	OK         bool // decoded
	BadPfx     bool
	Op         string
	Uncond     bool // ret, jmp (any), ud2, hlt, int3, iret
	GS         bool // %gs-prefixed site instruction (clsFS or clsFSBad)
	Rewritable bool // GS and clsFS
}

// ProbeStep decodes the instruction at off like the sweep's step.
func ProbeStep(code []byte, off int) ProbeInsn {
	x, _, ok := step(code, off)
	if !ok {
		return ProbeInsn{}
	}
	p := ProbeInsn{N: x.n, OK: true, BadPfx: x.badPfx, Op: x.op.String()}
	switch x.op {
	case x86asm.RET, x86asm.LRET, x86asm.JMP, x86asm.UD2, x86asm.HLT, x86asm.INT, x86asm.IRET, x86asm.IRETD, x86asm.IRETQ:
		p.Uncond = x.op != x86asm.INT || code[off] == 0xcc
	}
	if x.cls == clsFS || x.cls == clsFSBad {
		p.GS = hasGSPrefix(code[x.off : x.off+x.n])
		p.Rewritable = p.GS && x.cls == clsFS
	}
	return p
}
