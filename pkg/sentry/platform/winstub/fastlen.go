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
	"encoding/binary"
	"fmt"
	"os"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"
)

// The fast length path of the sweep (ADR 0068). fastStep decodes the common
// integer instructions from a table and defers everything else to step. For
// every instruction it takes it gives what step gives in off, n, next, hasTgt,
// tgt, cls (with rkind, rdst, ripDisp) and, for the ops the sweep tests (NOP,
// RET, JMP, LRET, IRET, SYSCALL), op; any other op is opOther. Windows take their
// members again from step (sink.site), so nothing else of an ins is read.
//
// It accepts an optional REX byte, then an opcode of the tables below; no other
// prefix (66, 67, f0, f2, f3, segments: they are not in the tables, also after
// REX), nothing within 15 bytes of the end of the code (step's truncation rules
// then never apply). Each table entry follows x86asm's decoder program for the
// opcode (tables.go): the ModRM.reg values it decodes, the immediate it reads
// in 64-bit mode, and whether its 64-bit operand size (REX.W) decodes at all.
// TestDecodeFastEnum checks every entry against step exhaustively.

// opOther is the op of a fast instruction whose op the sweep does not test
// (x86asm's invalid op: step gives it to instructions x86asm does not know too).
const opOther = x86asm.Op(0)

// fastOp describes one opcode of the fast tables (zero: not taken).
type fastOp struct {
	ok    bool
	modrm bool
	regs  uint8 // with modrm: the ModRM.reg values taken (bit r)
	imm   uint8 // bytes of immediate, or immV, immF6, immF7
	kind  uint8
	rex   uint8 // rexAny, rexNoW, rexNone
}

const (
	immV  = 0xFE // b8+r: 8 bytes with REX.W, else 4
	immF6 = 0xFD // f6: 1 byte for /0 (test), none for the others
	immF7 = 0xFC // f7: 4 bytes for /0 (test), none for the others
)

const (
	kPlain  = iota
	kNop    // op NOP
	kRet    // op RET, clsLastOnly
	kJmp    // jmp rel8/rel32: op JMP, clsBranch, target
	kJcc    // jcc rel8/rel32: clsBranch, target
	kCall   // call rel32: clsNever, target
	kGrpFF  // ff: /2 call (clsNever), /4 jmp (op JMP, clsLastOnly)
	kMovRip // 8b: a rip-relative load is clsRip
	kLea    // 8d: memory only; a rip-relative lea with REX.W is clsRip
)

const (
	rexAny  = iota
	rexNoW  // REX without W only (0f 1f: x86asm has no 64-bit form)
	rexNone // no REX (branches: branchCC reads the opcode at the first byte; 90: 41 90 is xchg)
)

var fastOne, fastTwo [256]fastOp

func init() {
	all := uint8(0xFF)
	set := func(t *[256]fastOp, ops []int, e fastOp) {
		e.ok = true
		if e.modrm && e.regs == 0 {
			e.regs = all
		}
		for _, op := range ops {
			t[op] = e
		}
	}
	rng := func(a, b int) []int {
		var s []int
		for i := a; i <= b; i++ {
			s = append(s, i)
		}
		return s
	}
	// One-byte map.
	for alu := 0x00; alu <= 0x38; alu += 8 { // add or adc sbb and sub xor cmp
		set(&fastOne, rng(alu, alu+3), fastOp{modrm: true})
		set(&fastOne, []int{alu + 4}, fastOp{imm: 1})
		set(&fastOne, []int{alu + 5}, fastOp{imm: 4})
	}
	set(&fastOne, rng(0x50, 0x5F), fastOp{})                                                  // push, pop
	set(&fastOne, []int{0x63, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A}, fastOp{modrm: true}) // movsxd test xchg mov
	set(&fastOne, []int{0x8B}, fastOp{modrm: true, kind: kMovRip})
	set(&fastOne, []int{0x8D}, fastOp{modrm: true, kind: kLea})
	set(&fastOne, []int{0x68}, fastOp{imm: 4})
	set(&fastOne, []int{0x69}, fastOp{modrm: true, imm: 4})
	set(&fastOne, []int{0x6A}, fastOp{imm: 1})
	set(&fastOne, []int{0x6B}, fastOp{modrm: true, imm: 1})
	set(&fastOne, rng(0x70, 0x7F), fastOp{imm: 1, kind: kJcc, rex: rexNone})
	set(&fastOne, []int{0x80, 0x83}, fastOp{modrm: true, imm: 1})
	set(&fastOne, []int{0x81}, fastOp{modrm: true, imm: 4})
	set(&fastOne, []int{0x8F}, fastOp{modrm: true, regs: 1 << 0}) // pop (other /r: none)
	set(&fastOne, []int{0x90}, fastOp{kind: kNop, rex: rexNone})
	set(&fastOne, []int{0x98, 0x99, 0xC9}, fastOp{}) // cwde/cdqe, cdq/cqo, leave
	set(&fastOne, []int{0xA8}, fastOp{imm: 1})
	set(&fastOne, []int{0xA9}, fastOp{imm: 4})
	set(&fastOne, rng(0xB0, 0xB7), fastOp{imm: 1})
	set(&fastOne, rng(0xB8, 0xBF), fastOp{imm: immV})
	noSix := all &^ (1 << 6) // shifts: /6 does not decode
	set(&fastOne, []int{0xC0, 0xC1}, fastOp{modrm: true, regs: noSix, imm: 1})
	set(&fastOne, rng(0xD0, 0xD3), fastOp{modrm: true, regs: noSix})
	set(&fastOne, []int{0xC2}, fastOp{imm: 2, kind: kRet, rex: rexNone})
	set(&fastOne, []int{0xC3}, fastOp{kind: kRet, rex: rexNone})
	set(&fastOne, []int{0xC6}, fastOp{modrm: true, regs: 1 << 0, imm: 1}) // mov (c6 f8: xabort)
	set(&fastOne, []int{0xC7}, fastOp{modrm: true, regs: 1 << 0, imm: 4}) // mov (c7 f8: xbegin)
	set(&fastOne, []int{0xE8}, fastOp{imm: 4, kind: kCall, rex: rexNone})
	set(&fastOne, []int{0xE9}, fastOp{imm: 4, kind: kJmp, rex: rexNone})
	set(&fastOne, []int{0xEB}, fastOp{imm: 1, kind: kJmp, rex: rexNone})
	set(&fastOne, []int{0xF6}, fastOp{modrm: true, regs: all &^ (1 << 1), imm: immF6}) // (/1 does not decode)
	set(&fastOne, []int{0xF7}, fastOp{modrm: true, regs: all &^ (1 << 1), imm: immF7})
	set(&fastOne, []int{0xFE}, fastOp{modrm: true, regs: 1<<0 | 1<<1})                                    // inc dec
	set(&fastOne, []int{0xFF}, fastOp{modrm: true, regs: 1<<0 | 1<<1 | 1<<2 | 1<<4 | 1<<6, kind: kGrpFF}) // inc dec call jmp push
	// 0f map.
	set(&fastTwo, []int{0x1F}, fastOp{modrm: true, regs: 1 << 0, kind: kNop, rex: rexNoW})
	set(&fastTwo, rng(0x40, 0x4F), fastOp{modrm: true}) // cmovcc
	set(&fastTwo, rng(0x80, 0x8F), fastOp{imm: 4, kind: kJcc, rex: rexNone})
	set(&fastTwo, rng(0x90, 0x9F), fastOp{modrm: true, regs: 1 << 0}) // setcc (other /r: left to step)
	set(&fastTwo, []int{0xA3, 0xA5, 0xAB, 0xAD, 0xAF, 0xB0, 0xB1, 0xB3, 0xB6, 0xB7, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF, 0xC0, 0xC1}, fastOp{modrm: true})
	set(&fastTwo, []int{0xA4, 0xAC}, fastOp{modrm: true, imm: 1})                            // shld shrd imm8
	set(&fastTwo, []int{0xBA}, fastOp{modrm: true, regs: 1<<4 | 1<<5 | 1<<6 | 1<<7, imm: 1}) // bt bts btr btc imm8
	set(&fastTwo, rng(0xC8, 0xCF), fastOp{})                                                 // bswap
}

// fastStep decodes the instruction at off if the fast tables take it (fast);
// otherwise the caller uses step. ok is true whenever fast is.
func fastStep(code []byte, off int) (x ins, next int, ok, fast bool) {
	if off < 0 || off+15 > len(code) {
		return
	}
	b := code[off : off+15]
	i := 0
	rex := byte(0)
	if b[0]&0xF0 == 0x40 {
		rex, i = b[0], 1
	}
	var e *fastOp
	if b[i] == 0x0F {
		e = &fastTwo[b[i+1]]
		i += 2
	} else {
		e = &fastOne[b[i]]
		i++
	}
	if !e.ok || rex != 0 && (e.rex == rexNone || e.rex == rexNoW && rex&8 != 0) {
		return
	}
	x.off, x.op, x.cls = off, opOther, clsOK
	rip, reg, disp := false, 0, 0
	if e.modrm {
		m := b[i]
		i++
		reg = int(m >> 3 & 7)
		if e.regs&(1<<reg) == 0 {
			return
		}
		switch mod, rm := m>>6, m&7; {
		case mod == 3:
			if e.kind == kLea {
				return // (lea needs memory)
			}
		case rm == 4:
			sib := b[i]
			i++
			if mod == 0 && sib&7 == 5 {
				i += 4
			}
		case mod == 0 && rm == 5:
			rip, disp = true, i
			i += 4
		}
		switch m >> 6 {
		case 1:
			i++
		case 2:
			i += 4
		}
	}
	imm := i
	switch e.imm {
	case immV:
		if rex&8 != 0 {
			i += 8
		} else {
			i += 4
		}
	case immF6:
		if reg == 0 {
			i++
		}
	case immF7:
		if reg == 0 {
			i += 4
		}
	default:
		i += int(e.imm)
	}
	x.n = i
	switch e.kind {
	case kNop:
		x.op = x86asm.NOP
	case kRet:
		x.op, x.cls = x86asm.RET, clsLastOnly
	case kJmp, kJcc, kCall:
		rel := int(int8(b[imm]))
		if e.imm == 4 {
			rel = int(int32(binary.LittleEndian.Uint32(b[imm:])))
		}
		x.hasTgt, x.tgt, x.cls = true, off+i+rel, clsBranch
		switch e.kind {
		case kJmp:
			x.op = x86asm.JMP
		case kCall:
			x.cls = clsNever
		}
	case kGrpFF:
		switch reg {
		case 2:
			x.cls = clsNever // (call)
		case 4:
			x.op, x.cls = x86asm.JMP, clsLastOnly
		}
	}
	if rip {
		// classify: a rip-relative operand makes it clsNever, but for the
		// loads ripClass relocates (mov to a 32- or 64-bit register, lea to a
		// 64-bit one).
		x.cls = clsNever
		w := rex&8 != 0
		if e.kind == kMovRip || e.kind == kLea && w {
			x.rkind, x.cls = ripLoad32, clsRip
			switch {
			case e.kind == kLea:
				x.rkind = ripLea
			case w:
				x.rkind = ripLoad64
			}
			x.rdst = uint8(reg) | (rex&4)<<1
			x.ripDisp = int32(binary.LittleEndian.Uint32(b[disp:]))
		}
	}
	return x, off + x.n, true, true
}

// Modes of the sweep's decoder (WINSTUB_FASTSCAN): "0" step alone; "check" both,
// stopping on any difference (the result is step's); otherwise the fast path.
const (
	fastScanOn = iota
	fastScanOff
	fastScanCheck
)

var fastScanMode = func() int {
	switch os.Getenv("WINSTUB_FASTSCAN") {
	case "0":
		return fastScanOff
	case "check":
		return fastScanCheck
	}
	return fastScanOn
}()

// sweepStep is step for the sweep: the fast path where it applies (fast).
func sweepStep(code []byte, off int) (x ins, next int, ok, fast bool) {
	switch fastScanMode {
	case fastScanOn:
		if x, next, ok, fast = fastStep(code, off); fast {
			return
		}
	case fastScanCheck:
		f, fnext, _, fast := fastStep(code, off)
		x, next, ok = step(code, off)
		if fast {
			if d := fastDiff(f, fnext, x, next, ok); d != "" {
				panic(fmt.Sprintf("winstub: the fast length path disagrees with step at %#x (% x): %s", off, code[off:min(len(code), off+15)], d))
			}
		}
		return x, next, ok, fast
	}
	x, next, ok = step(code, off)
	return x, next, ok, false
}

// fastDiff describes how the fast path's f (next fnext) differs from step's x
// in what the fast path promises ("" if it does not).
func fastDiff(f ins, fnext int, x ins, next int, ok bool) string {
	opClass := func(op x86asm.Op) x86asm.Op {
		switch op {
		case x86asm.NOP, x86asm.RET, x86asm.JMP, x86asm.LRET, x86asm.IRET, x86asm.SYSCALL:
			return op
		}
		return opOther
	}
	switch {
	case !ok:
		return "step decodes nothing"
	case f.off != x.off || f.n != x.n || fnext != next:
		return fmt.Sprintf("off/n/next %d/%d/%d, step %d/%d/%d", f.off, f.n, fnext, x.off, x.n, next)
	case f.hasTgt != x.hasTgt || f.hasTgt && f.tgt != x.tgt:
		return fmt.Sprintf("target %v %d, step %v %d", f.hasTgt, f.tgt, x.hasTgt, x.tgt)
	case f.op != opClass(x.op):
		return fmt.Sprintf("op %v, step %v", f.op, x.op)
	case f.cls != x.cls || f.rkind != x.rkind || f.rdst != x.rdst || f.ripDisp != x.ripDisp:
		return fmt.Sprintf("cls %d rip %d %d %d, step %d rip %d %d %d", f.cls, f.rkind, f.rdst, f.ripDisp, x.cls, x.rkind, x.rdst, x.ripDisp)
	}
	return ""
}
