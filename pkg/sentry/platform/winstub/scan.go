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
	"errors"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"
)

// This file is the part of the patcher that depends only on the code bytes (no
// Windows API): decoding, finding syscall and %fs sites, choosing the window of
// instructions a patch replaces, and building the veneers of %fs sites (ADR 0020).
// It builds on every OS so that tools/windows/fsscan can report on Linux binaries.

// Instruction classes for displacing an instruction into a veneer.
const (
	clsOK       = iota // can be copied byte for byte
	clsLastOnly        // ret or indirect jmp: only as the last displaced instruction
	clsNever           // relative branch, call, int, ud2, other rip-relative, ...
	clsFS              // %fs memory access the veneer builder can rewrite
	clsFSBad           // %fs memory access in an encoding it cannot rewrite
	clsRip             // mov/lea of a rip-relative address into a register: relocatable
	clsBranch          // jmp or jcc rel8/rel32: only as the last displaced instruction, as an absolute jump
)

// Kinds of relocatable rip-relative instructions (ins.rkind).
const (
	ripLoad64 = iota + 1
	ripLoad32
	ripLea
)

type ins struct {
	off    int
	n      int
	op     x86asm.Op
	cls    uint8
	hasTgt bool
	tgt    int // branch target as an offset in the scanned range
	// clsRip: the address is off+n+ripDisp, the destination register rdst
	rkind   uint8
	rdst    uint8
	ripDisp int32
	// What a window may do with the instruction when it starts under the jump
	// (see effects; all false for instructions the decoder does not know).
	noFault bool   // it cannot fault: register operands only (or lea, nop)
	reexec  bool   // running it again gives the same result: writes registers only
	precise bool   // a fault or a stop at it leaves no part of it done
	rd, wr  uint16 // general registers it reads and writes (reexec)
}

// scanSite is what the patcher needs to know about one syscall or %fs
// instruction: the instructions around it (up to 3 before and after) and which
// are branch targets. It does not depend on the address the range is mapped at.
type scanSite struct {
	off int
	win [7]ins
	tgt [7]bool
	n   int
	s   int  // index of the site's instruction in win
	fs  bool // an %fs site (otherwise a syscall)
}

type scanResult struct {
	pairs int // 0f 05 byte pairs
	sites []scanSite
	// tail0f: the last byte is 0x0f and starts an instruction (the sweep reaches
	// it): a `syscall` whose second byte is the first byte of the next range.
	tail0f bool
	// tailB: the offsets of the instructions that start in the last 64 bytes of the
	// range (nil if the range was not decoded): a point where the next range's
	// decoding can begin on a real instruction boundary.
	tailB []int
	// end15: where the last instruction that ends at least 15 bytes before the
	// end of the range ends (from if there is none): splitFSAt decodes from there.
	end15 int
}

// ---- decoding ------------------------------------------------------------------

var errTruncated = errors.New("truncated instruction")

// classify sets the class of a decoded instruction (b holds its bytes).
func classify(in x86asm.Inst, b []byte, x *ins) {
	if fsMemOp(in) {
		x.cls = clsFSBad
		if rewritableFS(in, b) {
			x.cls = clsFS
		}
		return
	}
	x.cls = clsOK
	if in.PCRel != 0 {
		x.cls = clsNever
		if _, isRel := in.Args[0].(x86asm.Rel); !isRel {
			ripClass(in, x)
		} else if _, ok := branchCC(b); ok {
			x.cls = clsBranch
		}
		return
	}
	switch in.Op {
	case x86asm.SYSCALL, x86asm.SYSENTER, x86asm.INT, x86asm.CALL, x86asm.LCALL, x86asm.UD1, x86asm.UD2, x86asm.HLT, x86asm.INTO:
		x.cls = clsNever
	case x86asm.RET, x86asm.LRET, x86asm.JMP, x86asm.LJMP:
		x.cls = clsLastOnly
	}
}

// branchCC returns, for a jmp (cc -1) or jcc (its condition) with a rel8 or
// rel32 operand, the condition, and whether b is one. Prefixes other than the
// branch hints and bnd are refused (66 truncates rip on some CPUs).
func branchCC(b []byte) (cc int, ok bool) {
	i := 0
	for i < len(b) && (b[i] == 0x2E || b[i] == 0x3E || b[i] == 0xF2) {
		i++
	}
	switch {
	case i < len(b) && (b[i] == 0xEB || b[i] == 0xE9):
		return -1, true
	case i < len(b) && b[i] >= 0x70 && b[i] <= 0x7F:
		return int(b[i] & 0xF), true
	case i+1 < len(b) && b[i] == 0x0F && b[i+1] >= 0x80 && b[i+1] <= 0x8F:
		return int(b[i+1] & 0xF), true
	}
	return 0, false
}

// gpr returns the number of the general register r (0 for rax..al..ah) and
// whether writing it as a destination replaces the whole register; -1 if r is
// none.
func gpr(r x86asm.Reg) (int, bool) {
	switch {
	case r >= x86asm.AL && r <= x86asm.R15B:
		i := int(r - x86asm.AL)
		if i >= 4 {
			i -= 4 // (al cl dl bl ah ch dh bh spl bpl sil dil r8b..: ah..bh are rax..rbx)
		}
		return i, false
	case r >= x86asm.AX && r <= x86asm.R15W:
		return int(r - x86asm.AX), false
	case r >= x86asm.EAX && r <= x86asm.R15L:
		return int(r - x86asm.EAX), true
	case r >= x86asm.RAX && r <= x86asm.R15:
		return int(r - x86asm.RAX), true
	}
	return -1, false
}

// effects fills in what planFSWindow needs to know about an instruction that a
// window displaces under the bytes of the jump, where a thread must never be
// reported (a signal handler returning there with a plain ret would run the
// jump's bytes). A thread stopped at such an instruction (a fault, an interrupt)
// is reported at the window start instead when the instructions before it can
// run again (reexec: they only write registers that none of them reads, nor it) and it
// left nothing half done (precise; not so for string instructions, gathers, or a
// relocated rip-relative load, which takes two instructions in the veneer).
// Otherwise the instruction must not fault (noFault), and interrupts wait until
// the thread is past it.
func effects(in x86asm.Inst, x *ins) {
	var rd, wr uint16
	memDst, other := false, false
	hasMem := false
	for i, a := range in.Args {
		if a == nil {
			break
		}
		switch a := a.(type) {
		case x86asm.Reg:
			n, full := gpr(a)
			if n < 0 {
				other = true
				continue
			}
			if i == 0 {
				wr |= 1 << n
				if !full {
					rd |= 1 << n // (a partial write keeps the rest)
				}
			} else {
				rd |= 1 << n
			}
		case x86asm.Mem:
			hasMem = true
			memDst = memDst || i == 0
			for _, r := range []x86asm.Reg{a.Base, a.Index} {
				if n, _ := gpr(r); n >= 0 {
					rd |= 1 << n
				}
			}
		}
	}
	name := in.Op.String()
	switch in.Op {
	case x86asm.CMP, x86asm.TEST:
		rd |= wr // (they write only flags, which no re-executable instruction reads)
		wr, memDst = 0, false
	}
	switch in.Op {
	case x86asm.MOV, x86asm.MOVZX, x86asm.MOVSX, x86asm.MOVSXD, x86asm.LEA, x86asm.CMP, x86asm.TEST, x86asm.NOP:
		x.reexec = !memDst && !other && rd&wr == 0
	}
	switch in.Op {
	case x86asm.LEA, x86asm.NOP:
		x.noFault = !other
	case x86asm.MOV, x86asm.MOVZX, x86asm.MOVSX, x86asm.MOVSXD, x86asm.ADD, x86asm.ADC, x86asm.SUB, x86asm.SBB,
		x86asm.AND, x86asm.OR, x86asm.XOR, x86asm.CMP, x86asm.TEST, x86asm.INC, x86asm.DEC, x86asm.NEG, x86asm.NOT,
		x86asm.SHL, x86asm.SHR, x86asm.SAR, x86asm.ROL, x86asm.ROR, x86asm.IMUL, x86asm.XCHG, x86asm.BSWAP,
		x86asm.CBW, x86asm.CWDE, x86asm.CDQE, x86asm.CWD, x86asm.CDQ, x86asm.CQO, x86asm.BT, x86asm.BSF, x86asm.BSR:
		x.noFault = !hasMem && !other
	default:
		if strings.HasPrefix(name, "SET") || strings.HasPrefix(name, "CMOV") {
			x.noFault = !hasMem && !other
		}
	}
	if x.cls == clsBranch {
		x.noFault = true // (a fault at its target is reported there)
	}
	x.precise = x.cls != clsRip && !strings.Contains(name, "GATHER") && !strings.Contains(name, "SCATTER")
	switch in.Op {
	case x86asm.MOVSB, x86asm.MOVSW, x86asm.MOVSD, x86asm.MOVSQ, x86asm.STOSB, x86asm.STOSW, x86asm.STOSD, x86asm.STOSQ,
		x86asm.LODSB, x86asm.LODSW, x86asm.LODSD, x86asm.LODSQ, x86asm.SCASB, x86asm.SCASW, x86asm.SCASD, x86asm.SCASQ,
		x86asm.CMPSB, x86asm.CMPSW, x86asm.CMPSD, x86asm.CMPSQ, x86asm.INSB, x86asm.INSW, x86asm.INSD,
		x86asm.OUTSB, x86asm.OUTSW, x86asm.OUTSD:
		x.precise = false
	}
	switch {
	case in.Op == x86asm.MOV, in.Op == x86asm.MOVZX, in.Op == x86asm.MOVSX, in.Op == x86asm.MOVSXD, in.Op == x86asm.LEA, strings.HasPrefix(name, "SET"):
	default:
		rd |= wr // (the destination is read too: add, inc, cmov, ...)
	}
	switch in.Op {
	case x86asm.PUSH, x86asm.POP, x86asm.PUSHF, x86asm.POPF, x86asm.CALL, x86asm.RET, x86asm.LEAVE, x86asm.ENTER,
		x86asm.MUL, x86asm.DIV, x86asm.IDIV, x86asm.CBW, x86asm.CWDE, x86asm.CDQE, x86asm.CWD, x86asm.CDQ, x86asm.CQO,
		x86asm.CMPXCHG, x86asm.CMPXCHG8B, x86asm.CMPXCHG16B, x86asm.XLATB, x86asm.CPUID, x86asm.RDTSC, x86asm.LAHF, x86asm.SAHF:
		rd = 0xFFFF // (registers it reads without naming them: assume all)
	case x86asm.IMUL:
		if in.Args[1] == nil {
			rd = 0xFFFF
		}
	}
	x.rd, x.wr = rd, wr
}

// siteEffects fills in effects for the instructions around an %fs site (decoded
// again: doing it for every instruction of a text slows the sweep down). Those
// the decoder does not know, or reads with another length, keep none.
func siteEffects(code []byte, win []ins) {
	for k := range win {
		x := &win[k]
		if x.op == 0 || x.off < 0 || x.off+x.n > len(code) {
			continue
		}
		func() {
			defer func() { recover() }()
			if in, err := x86asm.Decode(code[x.off:x.off+x.n], 64); err == nil && in.Len == x.n && in.Op == x.op {
				effects(in, x)
			}
		}()
	}
}

// rollsBack reports whether a thread stopped at list[k] (k > a) of the window
// list[a..] may be reported at the window start instead: list[k] left nothing
// half done, list[a..k-1] can run again (see effects), and list[k] reads no
// register they write. (A signal handler that repairs a register list[k] uses
// and returns through sigreturn resumes at the window start; were that register
// written there, the repair would be undone and the fault come back forever.)
func rollsBack(list []ins, a, k int) bool {
	if !list[k].precise {
		return false
	}
	var rd, wr uint16
	for i := a; i < k; i++ {
		if !list[i].reexec {
			return false
		}
		rd, wr = rd|list[i].rd, wr|list[i].wr
	}
	return rd&wr == 0 && list[k].rd&wr == 0
}

// ripClass recognizes `mov (%rip-relative),%reg` and `lea (%rip-relative),%reg`,
// which a veneer can reproduce at any address by loading the absolute address.
func ripClass(in x86asm.Inst, x *ins) {
	dst, ok := in.Args[0].(x86asm.Reg)
	m, ok2 := in.Args[1].(x86asm.Mem)
	if !ok || !ok2 || m.Base != x86asm.RIP || m.Index != 0 || m.Segment != 0 || in.Args[2] != nil {
		return
	}
	switch {
	case in.Op == x86asm.LEA && dst >= x86asm.RAX && dst <= x86asm.R15 && in.DataSize == 64:
		x.rkind, x.rdst = ripLea, uint8(dst-x86asm.RAX)
	case in.Op == x86asm.MOV && dst >= x86asm.RAX && dst <= x86asm.R15 && in.DataSize == 64:
		x.rkind, x.rdst = ripLoad64, uint8(dst-x86asm.RAX)
	case in.Op == x86asm.MOV && dst >= x86asm.EAX && dst <= x86asm.R15L && in.DataSize == 32:
		x.rkind, x.rdst = ripLoad32, uint8(dst-x86asm.EAX)
	default:
		return
	}
	x.cls, x.ripDisp = clsRip, int32(m.Disp)
}

// ---- %fs instructions ---------------------------------------------------------

// fsMemOp reports whether in has a memory operand addressed through %fs (LEA and
// NOP ignore the segment).
func fsMemOp(in x86asm.Inst) bool {
	if in.Op == x86asm.LEA || in.Op == x86asm.NOP {
		return false
	}
	// (the decoder does not always record the segment of a VEX-encoded operand)
	pfx := false
	for _, p := range in.Prefix {
		if p == x86asm.PrefixFS || p == x86asm.PrefixFS|x86asm.PrefixImplicit {
			pfx = true
		}
	}
	for _, a := range in.Args {
		if m, ok := a.(x86asm.Mem); ok && (m.Segment == x86asm.FS || pfx && m.Segment == 0) {
			return true
		}
	}
	return false
}

// fsRaw is an %fs-prefixed instruction taken apart at the byte level.
type fsRaw struct {
	pre         []byte // legacy prefixes except the segment override
	rex         byte   // 0 if there is none
	opc         []byte
	reg         byte   // modrm.reg
	regx        int    // reg with its extension bit (REX.R, VEX.R)
	vex         []byte // the VEX prefix (2 or 3 bytes), if any
	vvvv        int    // VEX.vvvv: may name a general register (BMI)
	scale       byte   // sib.scale bits
	base, index int    // register numbers, -1 for none
	disp        int32
	tail        []byte // bytes after the displacement (immediates)
}

// parseFS takes apart a legacy-prefixed instruction with one %fs override and a
// register-based memory operand. Everything else (VEX/EVEX, string operations,
// moffs forms, rip-relative operands, address-size overrides) is not supported.
func parseFS(b []byte) (r fsRaw, ok bool) {
	i := 0
	sawFS := false
loop:
	for ; i < len(b); i++ {
		switch b[i] {
		case 0x64:
			sawFS = true
		case 0x66, 0xF0, 0xF2, 0xF3:
			r.pre = append(r.pre, b[i])
		default:
			break loop // includes 0x67 and the other segment prefixes
		}
	}
	if !sawFS || i >= len(b) {
		return r, false
	}
	if b[i]&0xF0 == 0x40 {
		r.rex = b[i]
		i++
	}
	if i >= len(b) {
		return r, false
	}
	c0 := b[i]
	switch c0 {
	case 0x62, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xD7, 0x6C, 0x6D, 0x6E, 0x6F:
		return r, false
	case 0xC4, 0xC5:
		n := 2
		if c0 == 0xC4 {
			n = 3
		}
		if len(r.pre) != 0 || i+n+1 > len(b) {
			return r, false
		}
		r.vex = b[i : i+n]
		rbit := int(^b[i+1]>>7) & 1
		if n == 3 {
			r.rex = 0x40 | (b[i+2]>>7)<<3 | byte(rbit)<<2 | (^b[i+1]>>6&1)<<1 | ^b[i+1]>>5&1
			r.vvvv = int(^b[i+2]>>3) & 15
		} else {
			r.vvvv = int(^b[i+1]>>3) & 15
		}
		r.regx = rbit << 3
		r.opc = b[i+n : i+n+1]
		i += n + 1
	case 0x0F:
		if i+1 >= len(b) {
			return r, false
		}
		n := 2
		if b[i+1] == 0x38 || b[i+1] == 0x3A {
			n = 3
		}
		if i+n >= len(b) {
			return r, false
		}
		r.opc = b[i : i+n]
		i += n
	default:
		r.opc = b[i : i+1]
		i++
	}
	if i >= len(b) {
		return r, false
	}
	mod, rm := b[i]>>6, b[i]&7
	r.reg = (b[i] >> 3) & 7
	r.regx |= int(r.reg)
	if len(r.vex) == 0 && r.rex&4 != 0 {
		r.regx |= 8
	}
	i++
	if mod == 3 {
		return r, false
	}
	if len(r.opc) == 2 && r.opc[0] == 0x0F && r.opc[1] == 0xC7 && r.reg == 1 {
		return r, false // cmpxchg8b/16b: implicit rax, rbx, rcx, rdx
	}
	xb, xx := 0, 0
	if r.rex&1 != 0 {
		xb = 8
	}
	if r.rex&2 != 0 {
		xx = 8
	}
	r.base, r.index = -1, -1
	dispLen := 0
	switch mod {
	case 1:
		dispLen = 1
	case 2:
		dispLen = 4
	}
	if rm == 4 {
		if i >= len(b) {
			return r, false
		}
		sib := b[i]
		i++
		r.scale = sib >> 6
		if idx := int(sib>>3)&7 | xx; idx != 4 {
			r.index = idx
		}
		if sib&7 == 5 && mod == 0 {
			dispLen = 4
		} else {
			r.base = int(sib&7) | xb
		}
	} else if rm == 5 && mod == 0 {
		return r, false // rip-relative
	} else {
		r.base = int(rm) | xb
	}
	if i+dispLen > len(b) {
		return r, false
	}
	switch dispLen {
	case 1:
		r.disp = int32(int8(b[i]))
	case 4:
		r.disp = int32(binary.LittleEndian.Uint32(b[i:]))
	}
	i += dispLen
	r.tail = b[i:]
	return r, true
}

// fsVexLen returns the length of the %fs-prefixed VEX instruction at the start
// of b, or 0 if there is none (or it cannot be rewritten).
func fsVexLen(b []byte) int {
	if len(b) < 5 || b[0] != 0x64 || (b[1] != 0xC4 && b[1] != 0xC5) {
		return 0
	}
	r, ok := parseFS(b)
	if !ok || len(r.vex) == 0 {
		return 0
	}
	n := len(b) - len(r.tail)
	m := 1
	if len(r.vex) == 3 {
		m = int(r.vex[1] & 0x1F)
	}
	switch {
	case m == 3:
		n++
	case m == 1:
		switch r.opc[0] {
		case 0x70, 0x71, 0x72, 0x73, 0xC2, 0xC4, 0xC5, 0xC6:
			n++
		}
	}
	if n > len(b) {
		return 0
	}
	return n
}

// modrmLen returns the length of the modrm byte at b[0] with its sib and
// displacement, and whether the operand is rip-relative (0 if b is too short).
func modrmLen(b []byte) (n int, ripRel bool) {
	if len(b) == 0 {
		return 0, false
	}
	mod, rm := b[0]>>6, b[0]&7
	n = 1
	if mod == 3 {
		return n, false
	}
	if rm == 4 {
		if len(b) < 2 {
			return 0, false
		}
		n++
		if mod == 0 && b[1]&7 == 5 {
			n += 4
		}
	} else if mod == 0 && rm == 5 {
		return n + 4, true
	}
	switch mod {
	case 1:
		n++
	case 2:
		n += 4
	}
	return n, false
}

// cetLen returns the length of the CET instruction at the start of b (endbr64/32, rdsspd/q,
// incsspd/q, saveprevssp, setssbsy, rstorssp), 0 if it is none.
func cetLen(b []byte) int {
	if len(b) < 4 || b[0] != 0xF3 {
		return 0
	}
	i := 1
	if b[i]&0xF0 == 0x40 {
		i++
	}
	if i+2 >= len(b) || b[i] != 0x0F {
		return 0
	}
	op, m := b[i+1], b[i+2]
	switch {
	case op == 0x1E && m>>6 == 3 && m>>3&7 != 0: // endbr (fa, fb), rdssp (/1)
		return i + 3
	case op == 0xAE && m>>6 == 3 && m>>3&7 == 5: // incssp
		return i + 3
	case op == 0x01 && (m == 0xEA || m == 0xE8): // saveprevssp, setssbsy
		return i + 3
	case op == 0x01 && m>>6 != 3 && m>>3&7 == 5: // rstorssp
		if n, _ := modrmLen(b[i+2:]); n > 0 {
			return i + 2 + n
		}
	}
	return 0
}

// unknownLen returns the length of an instruction that the decoder does not know and
// whose length follows from its encoding: VEX (BMI, mask registers, ...) and EVEX, and
// whether it addresses memory relative to rip. 0 if b is none.
func unknownLen(b []byte) (n int, ripRel bool) {
	if len(b) < 3 {
		return 0, false
	}
	var pre, op int // bytes before the opcode, the opcode map
	evex := false
	switch b[0] {
	case 0xC5:
		pre, op = 2, 1
	case 0xC4:
		pre, op = 3, int(b[1]&0x1F)
	case 0x62:
		pre, op, evex = 4, int(b[1]&7), true
	default:
		return 0, false
	}
	if len(b) <= pre {
		return 0, false
	}
	opcode := b[pre]
	n = pre + 1
	if !evex && op == 1 && opcode == 0x77 { // vzeroupper, vzeroall
		return n, false
	}
	m, rip := modrmLen(b[n:])
	if m == 0 {
		return 0, false
	}
	n += m
	if op == 3 || op == 1 && (opcode >= 0x70 && opcode <= 0x73 || opcode == 0xC2 || opcode >= 0xC4 && opcode <= 0xC6) {
		n++
	}
	return n, rip
}

func regNum(r x86asm.Reg) int {
	if r == 0 {
		return -1
	}
	if r >= x86asm.RAX && r <= x86asm.R15 {
		return int(r - x86asm.RAX)
	}
	return -2
}

// rewritableFS reports whether the %fs instruction b (decoded as in) can be
// rewritten: the byte-level parse agrees with the decoder's memory operand.
func rewritableFS(in x86asm.Inst, b []byte) bool {
	switch in.Op {
	case x86asm.LCALL, x86asm.LJMP, x86asm.RET, x86asm.LRET, x86asm.XLATB:
		return false
	}
	r, ok := parseFS(b)
	if !ok {
		return false
	}
	if (in.Op == x86asm.CALL || in.Op == x86asm.JMP) && r.branch() == 0 {
		return false
	}
	for _, a := range in.Args {
		m, isMem := a.(x86asm.Mem)
		if !isMem {
			continue
		}
		if m.Segment != x86asm.FS || regNum(m.Base) != r.base || regNum(m.Index) != r.index || int32(m.Disp) != r.disp { // (the decoder zero-extends a disp32)
			return false
		}
		if r.index >= 0 && int(m.Scale) != 1<<r.scale {
			return false
		}
	}
	return true
}

// regIsDigit reports whether the modrm.reg field of the instruction is an opcode
// extension (/digit) rather than a register. Opcodes not listed count as register.
func (r *fsRaw) regIsDigit() bool {
	if len(r.vex) > 0 {
		return false
	}
	switch len(r.opc) {
	case 1:
		switch o := r.opc[0]; {
		case o >= 0x80 && o <= 0x83, o == 0x8F, o == 0xC0, o == 0xC1, o == 0xC6, o == 0xC7, o >= 0xD0 && o <= 0xDF, o == 0xF6, o == 0xF7, o == 0xFE, o == 0xFF:
			return true
		}
	case 2:
		if r.opc[0] == 0x0F {
			switch o := r.opc[1]; {
			case o == 0xBA, o >= 0x90 && o <= 0x9F, o == 0x18, o == 0xAE, o == 0xC7, o == 0x0D, o == 0x01, o == 0x00:
				return true
			}
		}
	}
	return false
}

// byteReg reports whether modrm.reg names an 8-bit register (ah..bh without a REX
// prefix, spl..dil with one).
func (r *fsRaw) byteReg() bool {
	if len(r.vex) > 0 {
		return false
	}
	switch len(r.opc) {
	case 1:
		o := r.opc[0]
		return o < 0x40 && o&7 <= 2 && o&1 == 0 || o == 0x84 || o == 0x86 || o == 0x88 || o == 0x8A
	case 2:
		return r.opc[0] == 0x0F && (r.opc[1] == 0xB0 || r.opc[1] == 0xC0)
	}
	return false
}

// branch returns 2 for a near `call *%fs:mem` (ff /2), 4 for a near `jmp
// *%fs:mem` (ff /4), 0 for anything else. Its veneer loads the target and
// branches with the guest's registers and return address (buildFSVeneer).
func (r *fsRaw) branch() byte {
	if len(r.vex) == 0 && len(r.pre) == 0 && len(r.tail) == 0 && len(r.opc) == 1 && r.opc[0] == 0xFF && (r.reg == 2 || r.reg == 4) {
		return r.reg
	}
	return 0
}

// implicitRegs returns the registers among rax, rcx and rdx (bits 0 to 2) that the
// instruction uses without naming them, conservatively (all three when unsure).
func (r *fsRaw) implicitRegs() uint32 {
	const all = 1<<0 | 1<<1 | 1<<2
	if len(r.vex) > 0 {
		return all
	}
	switch len(r.opc) {
	case 1:
		switch r.opc[0] {
		case 0xF6, 0xF7: // mul, div, ...
			return 1<<0 | 1<<2
		case 0xD2, 0xD3: // shifts by %cl
			return 1 << 1
		case 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF: // x87
			return 0
		}
		if o := r.opc[0]; o >= 0x80 && o <= 0x8F || o >= 0xC0 && o <= 0xC7 || o == 0xFE || o < 0x40 {
			return 0
		}
		return all
	case 2:
		switch o := r.opc[1]; {
		case r.opc[0] != 0x0F:
			return all
		case o == 0xB0 || o == 0xB1: // cmpxchg
			return 1 << 0
		case o == 0xA5 || o == 0xAD: // shld, shrd by %cl
			return 1 << 1
		case o == 0xAF, o == 0xB6, o == 0xB7, o == 0xBE, o == 0xBF, o == 0xC0, o == 0xC1, o >= 0x10 && o <= 0x17, o >= 0x28 && o <= 0x2F, o >= 0x40 && o <= 0x4F, o >= 0x50 && o <= 0x7F && o != 0x77, o >= 0x90 && o <= 0x9F, o >= 0xD0:
			return 0 // moves, imul, movzx, xadd, cmov, setcc, SSE
		}
	}
	return all
}

// scratch picks the register the veneer uses for the base: not one the
// instruction uses (explicitly or, conservatively, implicitly). A register above
// rdi needs a REX prefix, which the veneer adds unless that would turn an 8-bit
// operand ah..bh into spl..dil. rax, rcx and rdx are the last resort.
func (r *fsRaw) scratch() (int, bool) {
	used := uint32(1 << 4) // rsp
	reg := r.regx
	digit := r.regIsDigit()
	if !digit {
		used |= 1 << reg
	}
	used |= 1 << r.vvvv
	highByte := !digit && r.rex == 0 && r.byteReg() && reg >= 4 && reg <= 7
	if highByte {
		used |= 1 << (reg - 4) // ah, ch, dh, bh: parts of rax, rcx, rdx, rbx
	}
	if r.base >= 0 {
		used |= 1 << r.base
	}
	if r.index >= 0 {
		used |= 1 << r.index
	}
	implicit := r.implicitRegs()
	cands := []int{3, 6, 7, 5}
	if r.rex != 0 || len(r.vex) == 0 && !highByte {
		cands = append(cands, 8, 9, 10, 11, 12, 13, 14, 15)
	}
	for _, c := range cands {
		if used&(1<<c) == 0 {
			return c, true
		}
	}
	for _, c := range []int{2, 1, 0} {
		if used&(1<<c) == 0 && implicit&(1<<c) == 0 {
			return c, true
		}
	}
	return 0, false
}

// emit encodes the instruction with its memory operand [r1 + index*scale + disp];
// the segment override is dropped.
func (r *fsRaw) emit(r1 int) []byte {
	out := append([]byte(nil), r.pre...)
	idx := 4
	if r.index >= 0 {
		idx = r.index
	}
	if len(r.vex) > 0 {
		out = append(out, r.vex[0])
		if len(r.vex) == 2 {
			out = append(out, r.vex[1]) // (a register above r7 cannot be in it: scratch() does not pick one)
		} else {
			b1 := r.vex[1] | 0x60
			if r.index >= 8 {
				b1 &^= 0x40
			}
			if r1 >= 8 {
				b1 &^= 0x20
			}
			out = append(out, b1, r.vex[2])
		}
	} else if r.rex != 0 || r1 >= 8 {
		rex := byte(0x40) | r.rex&0x0C
		if r.index >= 8 {
			rex |= 2
		}
		if r1 >= 8 {
			rex |= 1
		}
		out = append(out, rex)
	}
	out = append(out, r.opc...)
	out = append(out, 0x80|r.reg<<3|4, r.scale<<6|byte(idx&7)<<3|byte(r1&7))
	out = binary.LittleEndian.AppendUint32(out, uint32(r.disp))
	return append(out, r.tail...)
}

// gsMov encodes `mov %gs:off,r` (load) or `mov r,%gs:off` (store), 64 bit.
func gsMov(load bool, r int, off uint32) []byte {
	op := byte(0x89)
	if load {
		op = 0x8B
	}
	b := []byte{0x65, 0x48 | byte(r>>3)<<2, op, byte(r&7)<<3 | 4, 0x25}
	return binary.LittleEndian.AppendUint32(b, off)
}

// ---- windows --------------------------------------------------------------------

// planFSWindow chooses the instructions list[a..b] (a <= s <= b, contiguous) that
// a jump to a veneer replaces for the %fs instruction list[s]: at least minLen
// bytes, no branch target except at the first instruction, every other
// instruction copyable (ret/jmp only last), nothing free reports as taken.
// A thread stopped inside the veneer is reported at the instruction it stands
// for (fsFix). If that one starts after the jump, in its int3 filler, a thread
// that returns there (a signal handler that returns with ret, as Go's
// asyncPreempt does) traps and is sent into the veneer (windowResume). One that
// starts under the jump's bytes must either be reported at the window start
// (rollsBack) or never fault (noFault; interrupts wait until the thread is past
// it, see interrupt). The %fs instruction always faults. The shortest such
// window wins.
func planFSWindow(list []ins, tgt []bool, s, minLen int, free func(lo, hi int) bool) (a, b int, ok bool) {
	a, b, _, ok = planWindow(list, tgt, s, minLen, nil, free)
	return
}

// Pinned slots (ADR 0026): the far jump `jmp *abs32` is ff 24 25 and the slot's
// address; at window offsets 4 and 5 it has the address's bytes 1 and 2. A slot
// whose address has 0xcc there puts an int3 under the jump where an instruction
// of the window starts, so that instruction may fault and be reported there
// like one in the filler (windowResume). pinAt4 and pinAt5 are the bits of the
// pin mask.
const (
	pinAt4 = 1 << iota
	pinAt5
)

// planFSPinned is planFSWindow for the 7-byte jump through a pinned slot, for
// sites that have no window otherwise: an instruction under the jump that can
// neither roll back nor is free of faults may start at offset 4 or 5. It
// returns the offsets to pin. avail reports whether a slot of a kind (pin mask)
// is left; nil: all are. The shortest window whose kind is left wins, so a site
// whose shortest window needs a kind that is used up takes a longer one.
func planFSPinned(list []ins, tgt []bool, s int, avail func(pins uint8) bool, free func(lo, hi int) bool) (a, b int, pins uint8, ok bool) {
	if avail == nil {
		avail = func(uint8) bool { return true }
	}
	return planWindow(list, tgt, s, 7, avail, free)
}

// planWindow is planFSWindow, and planFSPinned when avail is set.
func planWindow(list []ins, tgt []bool, s, minLen int, avail func(pins uint8) bool, free func(lo, hi int) bool) (a, b int, pins uint8, ok bool) {
	pin := avail != nil
	contig := func(i int) bool { return i > 0 && list[i-1].off+list[i-1].n == list[i].off }
	best := 1 << 30
	for ia := s; ia >= 0 && ia >= s-3; ia-- {
		if ia < s && !contig(ia+1) {
			break
		}
		for ib := s; ib < len(list) && ib <= s+3; ib++ {
			if ib > s && (!contig(ib) || list[s].op == x86asm.CALL || list[s].op == x86asm.JMP) {
				break // (a call returns to the original bytes after it; nothing follows a jmp)
			}
			l := list[ib].off + list[ib].n - list[ia].off
			if l < minLen || l >= best {
				continue
			}
			good := true
			var need uint8
			for k := ia; k <= ib && good; k++ {
				c := list[k].cls
				if k != s && c != clsOK && c != clsRip && !((c == clsLastOnly || c == clsBranch) && k == ib) {
					good = false
				}
				if k > ia && tgt[k] {
					good = false
				}
				if o := list[k].off - list[ia].off; o > 0 && o < minLen && !rollsBack(list, ia, k) && (k == s || !list[k].noFault) {
					switch {
					case pin && o == 4:
						need |= pinAt4
					case pin && o == 5:
						need |= pinAt5
					default:
						good = false
					}
				}
			}
			if good && (need == 0 || avail(need)) && free(list[ia].off, list[ib].off+list[ib].n) {
				a, b, pins, best, ok = ia, ib, need, l, true
			}
		}
	}
	return
}

// ---- veneers ------------------------------------------------------------------------

// fsBound maps an instruction start in a veneer to the one it came from.
// roll: a thread stopped at it is reported at the window start when the
// instruction lies under the jump (rollsBack).
type fsBound struct {
	v, o uint32
	roll bool
}

// fsVeneer is the code for one %fs window (ADR 0020):
//
//	displaced instructions before the %fs one
//	mov %r1,%gs:save            ; the guest's r1
//	mov %gs:fsbase,%r1
//	[lea (%r1,%base),%r1]
//	the instruction with [%r1+...] in place of %fs:...
//	mov %gs:save,%r1
//	displaced instructions after it
//	jmp *0(%rip) ; .quad end of the window
//
// A thread stopped inside it is moved back to the start of the %fs instruction
// (or, once that instruction has completed, forward past it) and r1 restored.
//
// A near call or jmp through %fs memory (branch 2 or 4) ends its window and
// becomes
//
//	mov %r1,%gs:save
//	mov %gs:fsbase,%r1
//	[lea (%r1,%base),%r1]
//	mov [%r1+...],%r1           ; the target
//	xchg %r1,%gs:save           ; r1 back, the slot holds the target
//	push ret(%rip)              ; call: the guest's return address
//	jmp *%gs:save
//	ret: .quad the guest address after the call
//
// A thread stopped in it before the jmp is reported at the instruction, r1
// restored up to the xchg and rsp raised again after the push (unwind).
type fsVeneer struct {
	code    []byte
	bnd     []fsBound // every displaced instruction and the %fs one, in code order
	r1      int
	saved   uint32 // code offset of the first instruction after the save
	restore uint32 // code offset of the restore
	rlen    uint32 // its length
	fsO     uint32 // window offset of the %fs instruction
	afterO  uint32 // window offset of what follows it
	winLen  uint32
	abs     []uint32 // code offsets of the 8-byte guest addresses in it (relocation)
	// A jcc that ends the window jumps to a stub at takenV (0: none) that jumps to
	// its target, w0+takenO; a thread stopped there is reported at the target.
	takenV uint32
	takenO int64
	branch byte   // 2 call, 4 jmp, 0 neither (fsRaw.branch)
	jmpAt  uint32 // branch: code offset of the final jmp (after the push of a call)
}

// buildFSVeneer builds the veneer for the window list[a..b] of code, which is
// mapped at base.
func buildFSVeneer(code []byte, base uint64, list []ins, a, b, s int) (*fsVeneer, bool) {
	for k := a; k <= b; k++ {
		if list[k].off < 0 || list[k].off+list[k].n > len(code) {
			return nil, false
		}
	}
	raw, ok := parseFS(code[list[s].off : list[s].off+list[s].n])
	if !ok {
		return nil, false
	}
	r1, ok := raw.scratch()
	if !ok {
		return nil, false
	}
	w0 := list[a].off
	v := &fsVeneer{r1: r1, fsO: uint32(list[s].off - w0), winLen: uint32(list[b].off + list[b].n - w0)}
	v.afterO = uint32(list[s].off + list[s].n - w0)
	var c []byte
	taken, hasTaken := 0, false // the target of a jcc at the end, as an offset in code
	displace := func(k int) bool {
		x := list[k]
		v.bnd = append(v.bnd, fsBound{uint32(len(c)), uint32(x.off - w0), k > a && rollsBack(list, a, k)})
		if x.cls == clsBranch {
			// The last instruction (planWindow): jmp *0(%rip) to the target, or a
			// jcc over the window's own end jump (14 bytes) to a stub that does.
			cc, _ := branchCC(code[x.off : x.off+x.n])
			if cc >= 0 {
				c = append(c, 0x70|byte(cc), 14)
				taken, hasTaken = x.tgt, true
				return true
			}
			c = append(c, 0xFF, 0x25, 0, 0, 0, 0)
			v.abs = append(v.abs, uint32(len(c)))
			c = binary.LittleEndian.AppendUint64(c, base+uint64(int64(x.tgt)))
			return true
		}
		if x.cls != clsRip {
			c = append(c, code[x.off:x.off+x.n]...)
			return true
		}
		dst := int(x.rdst)
		target := base + uint64(x.off+x.n) + uint64(int64(x.ripDisp))
		c = append(c, 0x48|byte(dst>>3), 0xB8|byte(dst&7))
		v.abs = append(v.abs, uint32(len(c)))
		c = binary.LittleEndian.AppendUint64(c, target)
		if x.rkind == ripLea {
			return true
		}
		rex := byte(0x40) | byte(dst>>3)<<2 | byte(dst>>3)
		if x.rkind == ripLoad64 {
			rex |= 8
		}
		if rex != 0x40 {
			c = append(c, rex)
		}
		c = append(c, 0x8B, 0x80|byte(dst&7)<<3|byte(dst&7))
		if dst&7 == 4 {
			c = append(c, 0x24)
		}
		c = binary.LittleEndian.AppendUint32(c, 0)
		return true
	}
	for k := a; k < s; k++ {
		displace(k)
	}
	v.bnd = append(v.bnd, fsBound{uint32(len(c)), v.fsO, s > a && rollsBack(list, a, s)})
	c = append(c, gsMov(false, r1, stubasm.TebSave)...)
	v.saved = uint32(len(c))
	c = append(c, gsMov(true, r1, stubasm.TebFS)...)
	if raw.base >= 0 {
		// lea (%r1,%base),%r1; rsp cannot be an index, so it becomes the base.
		sb, si := r1, raw.base
		if raw.base == 4 {
			sb, si = 4, r1
		}
		rex := byte(0x48) | byte(r1>>3)<<2 | byte(si>>3)<<1 | byte(sb>>3)
		c = append(c, rex, 0x8D, 0x40|byte(r1&7)<<3|4, byte(si&7)<<3|byte(sb&7), 0)
	}
	if v.branch = raw.branch(); v.branch != 0 {
		if b != s {
			return nil, false
		}
		load := raw
		load.opc, load.reg, load.rex = []byte{0x8B}, byte(r1&7), 0x48|byte(r1>>3)<<2
		c = append(c, load.emit(r1)...)
		v.restore = uint32(len(c))
		c = append(c, 0x65, 0x48|byte(r1>>3)<<2, 0x87, byte(r1&7)<<3|4, 0x25) // xchg %r1,%gs:save
		c = binary.LittleEndian.AppendUint32(c, stubasm.TebSave)
		v.rlen = uint32(len(c)) - v.restore
		lit := -1
		if v.branch == 2 {
			c = append(c, 0xFF, 0x35) // push ret(%rip)
			lit = len(c)
			c = append(c, 0, 0, 0, 0)
		}
		v.jmpAt = uint32(len(c))
		c = append(c, 0x65, 0xFF, 0x24, 0x25) // jmp *%gs:save
		c = binary.LittleEndian.AppendUint32(c, stubasm.TebSave)
		if lit >= 0 {
			binary.LittleEndian.PutUint32(c[lit:], uint32(len(c)-(lit+4)))
			v.abs = append(v.abs, uint32(len(c)))
			c = binary.LittleEndian.AppendUint64(c, base+uint64(list[s].off+list[s].n))
		}
		v.code = c
		return v, true
	}
	c = append(c, raw.emit(r1)...)
	v.restore = uint32(len(c))
	c = append(c, gsMov(true, r1, stubasm.TebSave)...)
	v.rlen = uint32(len(c)) - v.restore
	for k := s + 1; k <= b; k++ {
		displace(k)
	}
	v.bnd = append(v.bnd, fsBound{v: uint32(len(c)), o: v.winLen})
	c = append(c, 0xFF, 0x25, 0, 0, 0, 0)
	v.abs = append(v.abs, uint32(len(c)))
	c = binary.LittleEndian.AppendUint64(c, base+uint64(w0)+uint64(v.winLen))
	if hasTaken {
		v.takenV, v.takenO = uint32(len(c)), int64(taken-w0)
		c = append(c, 0xFF, 0x25, 0, 0, 0, 0)
		v.abs = append(v.abs, uint32(len(c)))
		c = binary.LittleEndian.AppendUint64(c, base+uint64(int64(taken)))
	}
	v.code = c
	return v, true
}

// ---- scanning -------------------------------------------------------------------

// The sweep (ADR 0027) decodes the text once, in chunks on several goroutines,
// and keeps only what the patcher needs: the sites with their windows and a
// bitmap of branch targets. A chunk after the first starts decoding at its first
// byte, usually inside an instruction; its decoding meets the true stream within
// a few instructions. So a chunk emits sites and targets only from its
// scanHead-th instruction on and keeps the instructions before (head); the join
// decodes serially from where the previous chunk ended until it meets the head,
// and runs that stretch through a sink of its own. A chunk that does not meet
// its head in time sends the whole text through the serial sweep.
var (
	scanMinChunk = 128 << 10
	scanHead     = 64
)

// step decodes the instruction at off and returns it (ok) and where decoding
// continues: after it, or one byte on where nothing decodes.
func step(code []byte, off int) (x ins, next int, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			x, next, ok = ins{}, off+1, false // (the decoder panicked: a truncated instruction at the end)
		}
	}()
	// CET instructions (endbr64 and endbr32 among them): the decoder reads them as other
	// instructions of other lengths
	if n := cetLen(code[off:min(len(code), off+16)]); n > 0 && off+n <= len(code) {
		return ins{off: off, n: n, op: x86asm.NOP, cls: clsOK}, off + n, true
	}
	inst, err := x86asm.Decode(code[off:], 64)
	if err == nil && off+inst.Len > len(code) {
		err = errTruncated // (a truncated instruction at the end of the range)
	}
	if err != nil || inst.Len == 0 {
		// The decoder knows no BMI/VEX instruction of this kind, but an %fs
		// access needs a patch whatever it is.
		if n := fsVexLen(code[off:min(len(code), off+16)]); n > 0 {
			return ins{off: off, n: n, cls: clsFS}, off + n, true
		}
		// Instructions it does not know (BMI, mask registers, CET) have a length
		// that follows from the encoding; skipping bytes instead would read the
		// middle of them as other instructions and swallow the next ones.
		if n, ripRel := unknownLen(code[off:min(len(code), off+16)]); n > 0 && off+n <= len(code) {
			x := ins{off: off, n: n, cls: clsOK}
			if ripRel {
				x.cls = clsNever
			}
			return x, off + n, true
		}
		return ins{}, off + 1, false
	}
	x = ins{off: off, n: inst.Len, op: inst.Op}
	classify(inst, code[off:off+inst.Len], &x)
	if x.cls != clsFS && x.cls != clsFSBad {
		// (an %fs-prefixed VEX instruction the decoder reads as something else)
		if n := fsVexLen(code[off:min(len(code), off+16)]); n > 0 {
			return ins{off: off, n: n, cls: clsFS}, off + n, true
		}
	}
	if rel, ok := inst.Args[0].(x86asm.Rel); ok {
		x.hasTgt, x.tgt = true, off+inst.Len+int(rel)
	}
	return x, off + inst.Len, true
}

// insnLen is the length step gives the instruction at the start of b (CET,
// %fs-prefixed VEX and BMI included), 0 if nothing decodes there. Every caller
// that needs a length uses it, so that they agree with the sweep.
func insnLen(b []byte) int {
	if x, _, ok := step(b, 0); ok {
		return x.n
	}
	return 0
}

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

// stopCursor walks the sorted forced boundaries (offsets) of a decode with
// increasing offsets. With none it costs a length test.
type stopCursor struct {
	s []int
	i int
}

func newStopCursor(stops []int, at int) stopCursor {
	return stopCursor{stops, sort.SearchInts(stops, at+1)}
}

// cross returns the boundary b with off < b < next, if there is one: the
// instruction [off,next) runs over where the decoder must resume.
func (c *stopCursor) cross(off, next int) (int, bool) {
	if len(c.s) == 0 {
		return 0, false
	}
	for c.i < len(c.s) && c.s[c.i] <= off {
		c.i++
	}
	if c.i < len(c.s) && c.s[c.i] < next {
		return c.s[c.i], true
	}
	return 0, false
}

// decodeRange decodes code linearly from from to end (instructions that start
// before end), skipping bytes that do not decode. An instruction that runs over a
// boundary of stops is dropped and decoding resumes at the boundary.
func decodeRange(code []byte, from, end int, list []ins, stops []int) []ins {
	sc := newStopCursor(stops, from)
	for off := from; off < end; {
		x, next, ok := step(code, off)
		if b, cut := sc.cross(off, next); cut {
			off = b
			continue
		}
		if ok {
			list = append(list, x)
		}
		off = next
	}
	return list
}

// sink takes the instructions of one stretch of the stream in order. Those fed
// with emit set it owns: it sets their branch targets in the bitmap and makes
// scan sites of them (their windows may reach into the instructions around).
type sink struct {
	code   []byte
	wantFS bool
	tgt    []uint64 // shared by the sinks of a sweep (atomic)
	ring   [7]ins
	emits  [7]bool
	n      int
	sites  []scanSite
	// Of the emitted instructions: the last ones (context for the next stretch),
	// the starts in the last 64 bytes, the last end at most 15 bytes before the end.
	last  []ins
	tailB []int
	end15 int
}

func (k *sink) mark(a int) {
	atomic.OrUint64(&k.tgt[a/64], 1<<(a%64))
}

func (k *sink) feed(x ins, emit bool) {
	i := k.n
	k.ring[i%7], k.emits[i%7] = x, emit
	k.n++
	if emit {
		if x.hasTgt && x.tgt >= 0 && x.tgt < len(k.code) {
			k.mark(x.tgt)
		}
		// The instruction after padding, a return or an unconditional jump is probably the
		// entry of a function that other ranges call (Debian's __read_nocancel begins after
		// 10 bytes of nop padding; a window across the padding made the call land in the
		// jump's filler and skip the syscall). Only branches inside the range are seen
		// above, so these count as targets too.
		if i > 0 {
			switch p := k.ring[(i-1)%7]; p.op {
			case x86asm.NOP, x86asm.RET, x86asm.JMP, x86asm.LRET, x86asm.IRET:
				if p.off+p.n == x.off && x.off < len(k.code) {
					k.mark(x.off)
				}
			}
		}
		if len(k.last) == 3 {
			copy(k.last, k.last[1:])
			k.last = k.last[:2]
		}
		k.last = append(k.last, x)
		if x.off >= len(k.code)-64 {
			k.tailB = append(k.tailB, x.off)
		}
		if e := x.off + x.n; e <= len(k.code)-15 {
			k.end15 = max(k.end15, e)
		}
	}
	if c := i - 3; c >= 0 {
		k.site(c, i)
	}
}

// flush makes the sites of the last instructions fed, whose windows end early.
func (k *sink) flush() {
	for c := max(0, k.n-3); c < k.n; c++ {
		k.site(c, k.n-1)
	}
}

// site makes the scan site of instruction c if it is one and emitted; its window
// reaches up to instruction hi.
func (k *sink) site(c, hi int) {
	x := &k.ring[c%7]
	if !k.emits[c%7] || x.op != x86asm.SYSCALL && !(k.wantFS && (x.cls == clsFS || x.cls == clsFSBad)) {
		return
	}
	lo := max(0, c-3)
	site := scanSite{off: x.off, n: hi - lo + 1, s: c - lo, fs: x.op != x86asm.SYSCALL}
	for j := lo; j <= hi; j++ {
		site.win[j-lo] = k.ring[j%7]
	}
	if site.fs {
		siteEffects(k.code, site.win[:site.n])
	}
	k.sites = append(k.sites, site)
}

// chunkScan is what the sweep of one chunk [lo,hi) leaves.
type chunkScan struct {
	sink
	head    []ins // the first scanHead+3 instructions (chunks after the first)
	enough  bool  // it decoded that many before hi
	lastEnd int   // where its last emitted instruction ends (-1: none)
}

// sweepChunk decodes [lo,hi) and the 3 instructions after it (the windows of
// the sites at its end), emitting from instruction emitFrom on.
func sweepChunk(code []byte, tgt []uint64, wantFS bool, lo, hi, emitFrom int, stops []int) *chunkScan {
	c := &chunkScan{sink: sink{code: code, wantFS: wantFS, tgt: tgt, end15: -1}, lastEnd: -1}
	after := 0
	sc := newStopCursor(stops, lo)
	for off := lo; off < len(code) && after < 3; {
		x, next, ok := step(code, off)
		if b, cut := sc.cross(off, next); cut {
			off = b
			continue
		}
		off = next
		if !ok {
			continue
		}
		if x.off >= hi {
			after++
			c.feed(x, false)
			continue
		}
		i := c.n
		if emitFrom > 0 && i < emitFrom+3 {
			c.head = append(c.head, x)
		}
		c.feed(x, i >= emitFrom)
		if i >= emitFrom {
			c.lastEnd = x.off + x.n
		}
	}
	c.flush()
	c.enough = emitFrom == 0 || len(c.head) == emitFrom+3 && c.head[emitFrom+2].off < hi
	return c
}

// joinChunk decodes serially from where the stream before chunk c ended (prev)
// until it meets c's head, and makes the sites and targets of that stretch and
// of the head. false: they did not meet within the head.
func joinChunk(code []byte, tgt []uint64, wantFS bool, prev, c *chunkScan, stops []int) (*sink, bool) {
	h := scanHead
	if !c.enough || len(prev.last) < 3 || prev.lastEnd < 0 {
		return nil, false
	}
	k := &sink{code: code, wantFS: wantFS, tgt: tgt, end15: -1}
	for _, x := range prev.last {
		k.feed(x, false)
	}
	pos := prev.lastEnd
	sc := newStopCursor(stops, pos)
	j := 0
	for {
		j = sort.Search(len(c.head), func(i int) bool { return c.head[i].off >= pos })
		if j > h-3 {
			return nil, false
		}
		if c.head[j].off == pos {
			break
		}
		x, next, ok := step(code, pos)
		if b, cut := sc.cross(pos, next); cut {
			pos = b
			continue
		}
		pos = next
		if ok {
			k.feed(x, true)
		}
	}
	for i := j; i < len(c.head); i++ {
		k.feed(c.head[i], i < h)
	}
	return k, true
}

// scanText finds every syscall instruction in code (decoded from from on) and
// its surroundings, and, with wantFS, every %fs instruction.
//
// stops (sorted offsets, or nil) are where the decoder resumes: the start of the
// code after a range that no FDE covers. The end of a table there can decode as a
// long instruction that runs on into the next function and swallows its first
// instructions, a real syscall or %fs load among them; an instruction that runs
// over a stop is dropped and decoding goes on at the stop. A guest can put an FDE
// start in the middle of an instruction to drop a real syscall from the sweep; it
// then runs unpatched and the tripwire ends it (the trust level of ADR 0042).
func scanText(code []byte, from int, wantFS bool, stops []int) *scanResult {
	r := &scanResult{}
	for i := 0; i+1 < len(code); i++ {
		if code[i] == 0x0F && code[i+1] == 0x05 {
			r.pairs++
		}
	}
	if !wantFS && r.pairs == 0 && (len(code) == 0 || code[len(code)-1] != 0x0F) {
		r.end15 = from
		return r
	}
	n := len(code) - from
	workers := min(runtime.GOMAXPROCS(0), n/scanMinChunk)
	var sinks []*sink
	tgt := make([]uint64, (len(code)+63)/64)
	if workers >= 2 && scanHead >= 3 {
		cs := (n + workers - 1) / workers
		chunks := make([]*chunkScan, workers)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				lo, hi := from+w*cs, from+min((w+1)*cs, n)
				emitFrom := 0
				if w > 0 {
					emitFrom = scanHead
				}
				chunks[w] = sweepChunk(code, tgt, wantFS, lo, hi, emitFrom, stops)
			}(w)
		}
		wg.Wait()
		sinks = append(sinks, &chunks[0].sink)
		for w := 1; w < workers && sinks != nil; w++ {
			k, ok := joinChunk(code, tgt, wantFS, chunks[w-1], chunks[w], stops)
			if !ok {
				sinks = nil
				break
			}
			sinks = append(sinks, k, &chunks[w].sink)
		}
		if sinks == nil {
			clear(tgt) // (a chunk that never met the stream marked targets of its own)
		}
	}
	if sinks == nil {
		sinks = []*sink{&sweepChunk(code, tgt, wantFS, from, len(code), 0, stops).sink}
	}
	r.end15 = from
	var lastStart, end = -1, from
	for _, k := range sinks {
		r.sites = append(r.sites, k.sites...)
		r.end15 = max(r.end15, k.end15)
		if m := len(k.last); m > 0 && k.last[m-1].off > lastStart {
			lastStart, end = k.last[m-1].off, k.last[m-1].off+k.last[m-1].n
		}
		for i := len(k.tailB) - 1; i >= 0; i-- {
			r.tailB = append(r.tailB, k.tailB[i])
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(r.tailB)))
	// (the decoder may or may not report a lone 0x0f as an instruction)
	r.tail0f = len(code) > 0 && (end == len(code)-1 || lastStart == len(code)-1) && code[len(code)-1] == 0x0F
	for i := range r.sites {
		s := &r.sites[i]
		for k := 0; k < s.n; k++ {
			a := s.win[k].off
			s.tgt[k] = a < len(code) && tgt[a/64]&(1<<(a%64)) != 0
		}
	}
	return r
}

// FSClassCount counts %fs instructions by how a patch can reach them.
type FSClassCount struct {
	Direct int // the instruction itself is long enough for the jump
	Window int // shorter, but a window of neighbouring instructions fits
	Pin    int // only a 7-byte window through a pinned slot fits (ADR 0026)
	None   int // none
}

// FSReport is the result of ScanFS.
type FSReport struct {
	Total     int          // %fs memory instructions
	Unsupp    int          // of those, in an encoding the rewrite does not handle
	Rip       int          // supported ones whose best window relocates a rip-relative load
	Near, Far FSClassCount // jump rel32 (5 bytes), jump through a low slot (7 bytes)
}

// ScanFS counts the %fs instructions of code by class (see FSClassCount): Near
// when the veneer is within rel32 reach of the code, Far otherwise.
func ScanFS(code []byte) FSReport {
	var rep FSReport
	scan := scanText(code, 0, true, nil)
	for i := range scan.sites {
		site := &scan.sites[i]
		if !site.fs {
			continue
		}
		rep.Total++
		x := site.win[site.s]
		if x.cls == clsFSBad {
			rep.Unsupp++
			continue
		}
		win, tgt := site.win[:site.n], site.tgt[:site.n]
		for j, minLen := range []int{5, 7} {
			cc := &rep.Near
			if j == 1 {
				cc = &rep.Far
			}
			if x.n >= minLen {
				cc.Direct++
				continue
			}
			a, b, ok := planFSWindow(win, tgt, site.s, minLen, func(int, int) bool { return true })
			if !ok {
				if _, _, _, pinned := planFSPinned(win, tgt, site.s, nil, func(int, int) bool { return true }); pinned {
					cc.Pin++
				} else {
					cc.None++
				}
				continue
			}
			cc.Window++
			if j == 1 {
				for k := a; k <= b; k++ {
					if win[k].cls == clsRip {
						rep.Rip++
						break
					}
				}
			}
		}
	}
	return rep
}

// FSWindow is a window of several instructions that a patch replaces by one jump
// (the instructions after the first are only reachable through the veneer).
type FSWindow struct {
	Lo, Hi int   // the bytes the window covers
	Insn   []int // offsets of the instructions in it, the first is Lo
	Rip    []int // offsets (in the code) of the disp32 of the rip-relative loads in it
}

// FSWindows returns the windows the patcher would plan for the %fs instructions of
// code that are shorter than minLen (the others are patched in place), and the
// offsets of all decoded instructions.
func FSWindows(code []byte, minLen int) (wins []FSWindow, starts []int) {
	scan := scanText(code, 0, true, nil)
	for i := range scan.sites {
		site := &scan.sites[i]
		if !site.fs {
			continue
		}
		x := site.win[site.s]
		if x.cls == clsFSBad || x.n >= minLen {
			continue
		}
		win, tgt := site.win[:site.n], site.tgt[:site.n]
		a, b, ok := planFSWindow(win, tgt, site.s, minLen, func(int, int) bool { return true })
		if !ok {
			continue
		}
		w := FSWindow{Lo: win[a].off, Hi: win[b].off + win[b].n}
		for k := a; k <= b; k++ {
			w.Insn = append(w.Insn, win[k].off)
			if win[k].cls == clsRip {
				w.Rip = append(w.Rip, win[k].off+win[k].n-4)
			}
		}
		wins = append(wins, w)
	}
	for _, x := range decodeRange(code, 0, len(code), nil, nil) {
		starts = append(starts, x.off)
	}
	return
}

// Decoded returns the offsets of the instructions the sweep over code finds, and of
// those of them that are %fs instructions (the decoder's view, for audits against
// another disassembler).
func Decoded(code []byte) (starts, fs []int) {
	for _, x := range decodeRange(code, 0, len(code), nil, nil) {
		starts = append(starts, x.off)
		if x.cls == clsFS || x.cls == clsFSBad {
			fs = append(fs, x.off)
		}
	}
	return
}

// splitFSAt reports whether the last bytes of code are the start of a
// %fs-prefixed instruction that continues in the next piece of text, and where it
// starts (-1 if not). The decoder cannot see such an instruction in either piece.
// The bytes are decoded again from pos, an instruction boundary at least 15
// bytes before the end (scanResult.end15), padded with zeros so that the
// decoder can tell how long the last instruction is.
func splitFSAt(code []byte, pos int) int {
	for pos < len(code) {
		padded := append(append(make([]byte, 0, len(code)-pos+15), code[pos:]...), make([]byte, 15)...)
		n := insnLen(padded)
		if n == 0 {
			pos++
			continue
		}
		if pos+n > len(code) {
			if hasFSPrefix(code[pos:]) {
				return pos
			}
			return -1
		}
		pos += n
	}
	return -1
}

// hasFSPrefix reports whether the instruction at the start of b has an %fs
// segment prefix among its legacy prefixes.
func hasFSPrefix(b []byte) bool {
	for i := 0; i < len(b) && i < 14; i++ {
		switch c := b[i]; {
		case c == 0x64:
			return true
		case c == 0x66 || c == 0x67 || c == 0xF0 || c == 0xF2 || c == 0xF3 || c == 0x2E || c == 0x36 || c == 0x3E || c == 0x26 || c == 0x65 || c >= 0x40 && c <= 0x4F:
		default:
			return false
		}
	}
	return false
}

// FSUnpatchable describes the %fs instructions of code for which no window of
// minLen bytes exists, nor a 7-byte one through a pinned slot (they run through the debugger), one line each: the site's
// offset and, for each instruction around it, offset, length, mnemonic, class and
// flags (T branch target, F cannot fault, R re-executable, P precise, B rolls back
// to the instruction before the site as window start).
func FSUnpatchable(code []byte, minLen int) (offs []int, desc []string) {
	scan := scanText(code, 0, true, nil)
	for i := range scan.sites {
		site := &scan.sites[i]
		if !site.fs {
			continue
		}
		x := site.win[site.s]
		if x.cls == clsFSBad || x.n >= minLen {
			continue
		}
		win, tgt := site.win[:site.n], site.tgt[:site.n]
		if _, _, ok := planFSWindow(win, tgt, site.s, minLen, func(int, int) bool { return true }); ok {
			continue
		}
		if _, _, _, ok := planFSPinned(win, tgt, site.s, nil, func(int, int) bool { return true }); ok {
			continue
		}
		var sb strings.Builder
		for k := range win {
			w := win[k]
			mark := " "
			if k == site.s {
				mark = "*"
			}
			f := ""
			if tgt[k] {
				f += "T"
			}
			if w.noFault {
				f += "F"
			}
			if w.reexec {
				f += "R"
			}
			if w.precise {
				f += "P"
			}
			if k > site.s && rollsBack(win, site.s, k) {
				f += "B"
			}
			sb.WriteString(fmt.Sprintf(" |%s%+d/%d %v c%d %s", mark, w.off-x.off, w.n, w.op, w.cls, f))
		}
		offs = append(offs, x.off)
		desc = append(desc, sb.String())
	}
	return
}
