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
	"bytes"
	"strings"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"
)

// classify sets the class of a decoded instruction (b holds its bytes).
func classify(in x86asm.Inst, b []byte, x *ins) {
	// (hasFSPrefix: the decoder keeps a VEX or EVEX payload among the prefixes, where
	// a payload byte of 0x64 looks like the %fs prefix)
	if fsMemOp(in) && hasFSPrefix(b) {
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

// fsMemOp reports whether in has a memory operand addressed through %fs or %gs (LEA and
// NOP ignore the segment).
func fsMemOp(in x86asm.Inst) bool {
	if in.Op == x86asm.LEA || in.Op == x86asm.NOP {
		return false
	}
	// (the decoder does not always record the segment of a VEX-encoded operand)
	pfx := false
	for _, p := range in.Prefix {
		if p == x86asm.PrefixFS || p == x86asm.PrefixFS|x86asm.PrefixImplicit || p == x86asm.PrefixGS || p == x86asm.PrefixGS|x86asm.PrefixImplicit {
			pfx = true
		}
	}
	for _, a := range in.Args {
		if m, ok := a.(x86asm.Mem); ok && (m.Segment == x86asm.FS || m.Segment == x86asm.GS || pfx && m.Segment == 0) {
			return true
		}
	}
	return false
}

// fsVexLen returns the length of the %fs-prefixed VEX instruction at the start
// of b, or 0 if there is none (or it cannot be rewritten).
func fsVexLen(b []byte) int {
	if len(b) < 5 || (b[0] != 0x64 && b[0] != 0x65) || (b[1] != 0xC4 && b[1] != 0xC5) {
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

// regNum32 is regNum for the 32-bit registers of an address-size-prefixed operand.
func regNum32(r x86asm.Reg) int {
	if r == 0 {
		return -1
	}
	if r >= x86asm.EAX && r <= x86asm.R15L {
		return int(r - x86asm.EAX)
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
	num := regNum
	if r.addr32 {
		num = regNum32
	}
	for _, a := range in.Args {
		m, isMem := a.(x86asm.Mem)
		if !isMem {
			continue
		}
		if m.Segment != x86asm.FS && !r.gs || m.Segment != x86asm.GS && r.gs || num(m.Base) != r.base || num(m.Index) != r.index || int32(m.Disp) != r.disp { // (the decoder zero-extends a disp32)
			return false
		}
		if r.index >= 0 && int(m.Scale) != 1<<r.scale {
			return false
		}
	}
	return true
}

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
	for _, p := range inst.Prefix {
		if p == 0 {
			break
		}
		x.badPfx = x.badPfx || p&x86asm.PrefixInvalid != 0
	}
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

// resyncGS is where a linear decode goes on after x, decoded at x.off (next and ok as
// step gave them), and whether it takes x. lost: the bytes before x.off did not
// decode. After such bytes (the int3 and 0xff padding between boot.oat's trampolines,
// `jmp *%gs:off`) the decode is out of step with the code, and x can be read out of
// the padding's last bytes and swallow the start of a real %gs instruction (`ff 65 ff`
// = jmp *-1(%rbp) eats the next trampoline's `65 ff`); so can x with a prefix the CPU
// refuses, which is no real instruction (libart's `67 f0 | 65 48 8b 04 25 d8 ..`). Such
// an x is not taken if a 0x65 inside it starts a rewritable %gs instruction: the
// decode goes on at the 0x65. Only out of step and only for %gs (ADR 0086: a rule that
// makes more sites must be measured); in step, a real instruction's bytes win.
func resyncGS(code []byte, x ins, next int, ok, lost bool) (int, bool) {
	if !ok || !lost && !x.badPfx || x.cls == clsFS && !x.badPfx {
		return next, ok
	}
	for p := x.off + 1; p < x.off+x.n; p++ {
		if code[p] != 0x65 {
			continue
		}
		if y, _, yok := step(code, p); yok && y.cls == clsFS && !y.badPfx {
			probeResync(code, x, p, lost)
			return p, false
		}
	}
	return next, ok
}

// decState is what a linear decode carries from one instruction to the next for
// resyncGS and entryAt: whether the bytes before did not decode (lost), and after an
// unconditional transfer the 16-aligned boundary that ends the bytes up to the next
// function entry (dead, -1 if none). org aligns the offsets: offset o is 16-aligned in
// the guest when (o+org)%16 == 0.
type decState struct {
	lost bool
	dead int
	org  int
}

func newDecState(org int) decState { return decState{dead: -1, org: org & 15} }

// at is s as it applies to an instruction at pos (a passed boundary is none).
func (s decState) at(pos int) decState {
	if s.dead >= 0 && pos >= s.dead {
		s.dead = -1
	}
	return s
}

// reset is the state at a forced boundary (stops): in step.
func (s *decState) reset() { s.lost, s.dead = false, -1 }

// next applies the resync rules to x, decoded at x.off (next and ok as step or the
// fast path gave them): where decoding goes on and whether it takes x.
func (s *decState) next(code []byte, x ins, next int, ok bool) (int, bool) {
	if ok {
		*s = s.at(x.off)
	}
	if ok && s.dead >= 0 && x.off+x.n > s.dead && entryAt(code, x, s.dead) {
		b := s.dead
		probeResyncWhy(code, x, b, "entry")
		s.reset()
		return b, false
	}
	next, ok = resyncGS(code, x, next, ok, s.lost)
	s.lost = !ok
	switch {
	case !ok:
	case endsFlow(code, x):
		e := x.off + x.n
		if b := e + (16-(e+s.org)&15)&15; b > e {
			s.dead = b
		} else {
			s.dead = -1
		}
	case x.off+x.n >= s.dead:
		s.dead = -1
	}
	return next, ok
}

// endsFlow reports whether no instruction runs after x: ret, jmp, ud2, hlt, int3.
func endsFlow(code []byte, x ins) bool {
	switch x.op {
	case x86asm.RET, x86asm.LRET, x86asm.JMP, x86asm.UD2, x86asm.HLT:
		return true
	}
	return x.n == 1 && code[x.off] == 0xCC
}

// entryAt reports whether the decode should drop x and go on at b, the first 16-aligned
// boundary after an unconditional transfer, which x runs over. Compilers start
// functions 16-aligned after the previous one's last jump or return; ART puts each
// compiled method's 4-byte OatQuickMethodHeader right before it, after zero padding.
// Padding and header bytes decode as anything, and the last such instruction can run
// over the method's entry and swallow its first instructions (boot.oat's
// InetAddressHolder.init: `0f 00 89 56 0c 65 48`, str, swallowed `mov %edx,0xc(%rsi)`
// and the 0x65 of `mov %gs:0x90,%rax`, the card table: the card mark wrote below
// 16 MiB). Only for %gs (ADR 0086): a 0x65 inside x at or after b that the decode from
// b reaches in step starts a rewritable %gs instruction that ends after x (an
// instruction whose own bytes hold a whole %gs instruction keeps them).
func entryAt(code []byte, x ins, b int) bool {
	end := x.off + x.n
	for p := bytes.IndexByte(code[b:end], 0x65); p >= 0; {
		at := b + p
		q := b
		for q < at {
			y, nq, ok := step(code, q)
			if !ok || y.n == 0 {
				break
			}
			q = nq
		}
		if q == at {
			if y, _, ok := step(code, at); ok && y.cls == clsFS && !y.badPfx && at+y.n > end {
				return true
			}
		}
		n := bytes.IndexByte(code[at+1:end], 0x65)
		if n < 0 {
			break
		}
		p += n + 1
	}
	return false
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
