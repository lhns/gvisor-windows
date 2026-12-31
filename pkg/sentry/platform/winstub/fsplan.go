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

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"
)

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
	gs          bool   // the override is %gs (ADR 0086), not %fs
	addr32      bool   // an address-size prefix (0x67): the address is 32 bits, before the segment base
}

// parseFS takes apart a legacy-prefixed instruction with one %fs or %gs override and a
// register-based memory operand, with or without an address-size prefix (addr32).
// Everything else (VEX/EVEX, string operations, moffs forms, rip-relative operands,
// other segment overrides) is not supported.
func parseFS(b []byte) (r fsRaw, ok bool) {
	i := 0
	sawFS, sawGS := false, false
loop:
	for ; i < len(b); i++ {
		switch b[i] {
		case 0x64:
			if sawFS {
				return r, false
			}
			sawFS = true
		case 0x65:
			if sawGS {
				return r, false
			}
			sawGS = true
		case 0x66, 0xF0, 0xF2, 0xF3:
			r.pre = append(r.pre, b[i])
		case 0x67:
			r.addr32 = true
		case 0x26, 0x2E, 0x36, 0x3E:
			return r, false // other segment overrides: not modelled
		default:
			break loop
		}
	}
	if sawFS == sawGS || i >= len(b) {
		return r, false // (none, or both)
	}
	r.gs = sawGS
	if b[i]&0xF0 == 0x40 {
		r.rex = b[i]
		i++
	}
	if i >= len(b) {
		return r, false
	}
	c0 := b[i]
	switch c0 {
	case 0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3: // a prefix after REX
		return r, false
	case 0x62, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xD7, 0x6C, 0x6D, 0x6E, 0x6F:
		return r, false
	case 0xC4, 0xC5:
		n := 2
		if c0 == 0xC4 {
			n = 3
		}
		if len(r.pre) != 0 || r.addr32 || i+n+1 > len(b) {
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

// fsFaultsWithoutBase reports whether the %fs access b (an instruction's bytes)
// faults when the %fs base is zero: no base or index register, and a displacement
// that leaves the address below 64 KiB or, negative, in the kernel half, where
// nothing is ever mapped. Native mode leaves such sites as they are: a lost base
// faults there and repairFS reloads it.
func fsFaultsWithoutBase(b []byte) bool {
	r, ok := parseFS(b)
	return ok && !r.gs && !r.addr32 && r.base < 0 && r.index < 0 && r.disp < 0x10000
}

// fsRelaxedFaults reports whether the %fs access b, right after prev and not a branch
// target, faults when the %fs base is zero because prev is `mov $imm32,%reg`
// (REX.W C7 /0, sign-extended) into its only address register: the linker's relaxed
// initial-exec TLS access. The bare address imm32+disp is then known.
func fsRelaxedFaults(prev, b []byte) bool {
	r, ok := parseFS(b)
	if !ok || r.gs || r.addr32 || r.base < 0 || r.index >= 0 || len(prev) != 7 || prev[0]&0xF8 != 0x48 || prev[1] != 0xC7 || prev[2]&0xF8 != 0xC0 {
		return false
	}
	if int(prev[2]&7)|int(prev[0]&1)<<3 != r.base {
		return false
	}
	return int64(int32(binary.LittleEndian.Uint32(prev[3:])))+int64(r.disp) < 0x10000
}

// fsGotFaults reports whether the %fs access b, the instruction win[s] and not a
// branch target, faults when the %fs base is zero because win[s-1] directly before it
// is `mov x(%rip),%reg` (64 bits) into its only address register and the slot it
// loads holds a static TLS offset: glibc's initial-exec access, `mov
// x@gottpoff(%rip),%reg; mov %fs:(%reg),...`. Static TLS offsets are negative (x86-64
// TLS variant II), so reg+disp is in the kernel half. isSlot says whether an offset
// (from code[0], the frame of win) is such a slot (the file's R_X86_64_TPOFF64
// relocations, elfdata.TLSSlots).
func fsGotFaults(win []ins, tgt []bool, s int, b []byte, isSlot func(off int64) bool) bool {
	if s <= 0 || tgt[s] {
		return false
	}
	x, prev := win[s], win[s-1]
	if prev.off+prev.n != x.off || prev.cls != clsRip || prev.rkind != ripLoad64 {
		return false
	}
	r, ok := parseFS(b)
	if !ok || r.gs || r.addr32 || r.base != int(prev.rdst) || r.index >= 0 || r.disp < -0x8000 || r.disp >= 0x8000 {
		return false
	}
	return isSlot(int64(x.off) + int64(prev.ripDisp))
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
func (r *fsRaw) scratch() (int, bool) { return r.pickScratch(0, false) }

// pickScratch is scratch for a register that is not in the set taken (bit per
// register). Registers above rdi are always usable when anyRex: the veneer's own
// instructions have a REX prefix (the second scratch register of addr32 forms).
func (r *fsRaw) pickScratch(taken uint32, anyRex bool) (int, bool) {
	used := uint32(1<<4) | taken // rsp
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
	if anyRex || r.rex != 0 || len(r.vex) == 0 && !highByte {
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

// gsLea32 encodes `lea disp(%base,%index,scale),%r1d` with a 32-bit address (0x67): the
// operand of raw before the segment base is added. It zero-extends into r1 and leaves
// the flags alone.
func gsLea32(r1 int, raw *fsRaw) []byte {
	rex := byte(0x40) | byte(r1>>3)<<2
	idx := byte(4)
	if raw.index >= 0 {
		idx = byte(raw.index & 7)
		rex |= byte(raw.index>>3) << 1
	}
	var b []byte
	if raw.base >= 0 {
		rex |= byte(raw.base >> 3)
		b = []byte{0x67, rex, 0x8D, 0x80 | byte(r1&7)<<3 | 4, raw.scale<<6 | idx<<3 | byte(raw.base&7)}
	} else {
		b = []byte{0x67, rex, 0x8D, byte(r1&7)<<3 | 4, raw.scale<<6 | idx<<3 | 5}
	}
	return binary.LittleEndian.AppendUint32(b, uint32(raw.disp))
}

// gsLeaAdd encodes `lea (%r1,%r2),%r1`: the segment base in r2 added without touching the flags.
func gsLeaAdd(r1, r2 int) []byte {
	rex := byte(0x48) | byte(r1>>3)<<2 | byte(r2>>3)<<1 | byte(r1>>3)
	return []byte{rex, 0x8D, 0x40 | byte(r1&7)<<3 | 4, byte(r2&7)<<3 | byte(r1&7), 0}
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

// planFSPadding is the window of a site that has no other (its neighbours are
// branch targets): the %fs instruction list[s] and the padding nop before it, which
// follows an unconditional jmp or a ret and is at least minLen long. The jump to the
// veneer goes in the nop; the %fs instruction becomes a 2-byte jmp back to the nop
// (patchFS). The veneer runs the nop and the %fs instruction and continues after
// it, which is what running the padding and the instruction does, so a branch to
// either, or to the padding, is right (ADR 0058). Nothing falls into the padding.
func planFSPadding(list []ins, tgt []bool, s, minLen int, free func(lo, hi int) bool) (a, b int, ok bool) {
	if s < 2 || list[s].n < 2 {
		return 0, 0, false
	}
	pad, before := list[s-1], list[s-2]
	if pad.op != x86asm.NOP || pad.n < minLen || pad.off+pad.n != list[s].off || before.off+before.n != pad.off {
		return 0, 0, false
	}
	if before.op != x86asm.JMP && before.op != x86asm.RET {
		return 0, 0, false
	}
	if !free(pad.off, list[s].off+list[s].n) {
		return 0, 0, false
	}
	return s - 1, s, true
}

// planFSNearPad finds, for the %fs instruction x of a site with no window, a run
// of nop padding within a 2-byte jmp of it: the run's first 2 bytes become a jmp
// over the run, the jump of jlen bytes to the veneer of x alone follows them, and x
// becomes a 2-byte jmp to that jump (patchFS). Whatever enters the run at its start
// (falling through, a branch) skips it as the nops did; only the jmp from x reaches
// the jump. No branch may target the run past its start (inner). It returns where
// the jump goes and where the run ends.
func planFSNearPad(pads []padRun, x ins, jlen int, free func(lo, hi int) bool) (at, end int, ok bool) {
	if x.n < 2 {
		return 0, 0, false
	}
	best, bestEnd := -1, 0
	for _, p := range pads {
		at := p.off + 2
		d := at - (x.off + 2)
		if p.inner || p.n < 2+jlen || p.n-2 > 127 || d < -128 || d > 127 || !free(p.off, p.off+p.n) {
			continue
		}
		if best < 0 || abs(d) < abs(best-(x.off+2)) {
			best, bestEnd = at, p.off+p.n
		}
	}
	return best, bestEnd, best >= 0
}

// planFSRelay is planFSNearPad with one hop: the site's 2-byte jmp goes to a hop in
// a run r1 of at least 4 bytes, `jmp <r1 end>; jmp rel8; int3...`, whose second jmp goes on to the
// jump to the veneer in a run r2 laid out as in planFSNearPad. Whatever enters r1 at
// its start skips the hop as it skipped the nops (the jmp goes to r1's end: what is
// left of a multi-byte nop after the hop is no instruction). It returns the hop
// (r1's start + 2), r1's end, the jump and the end of r2.
func planFSRelay(pads []padRun, x ins, jlen int, free func(lo, hi int) bool) (hop, end1, at, end int, ok bool) {
	if x.n < 2 {
		return 0, 0, 0, 0, false
	}
	best := 1 << 30
	for _, r1 := range pads {
		h := r1.off + 2
		d1 := h - (x.off + 2)
		if r1.inner || r1.n < 4 || r1.n-2 > 127 || d1 < -128 || d1 > 127 || !free(r1.off, r1.off+r1.n) {
			continue
		}
		for _, r2 := range pads {
			a := r2.off + 2
			d2 := a - (h + 2)
			if r2.off == r1.off || r2.inner || r2.n < 2+jlen || r2.n-2 > 127 || d2 < -128 || d2 > 127 || !free(r2.off, r2.off+r2.n) {
				continue
			}
			if c := abs(d1) + abs(d2); c < best {
				best, hop, end1, at, end, ok = c, h, r1.off+r1.n, a, r2.off+r2.n, true
			}
		}
	}
	return
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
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
// With an address-size prefix the flags-free form needs a second register r2 (saved in
// TebSave2, restored just before r1):
//
//	mov %r1,%gs:save; mov %r2,%gs:save2
//	mov %gs:fsbase,%r2
//	lea disp(%ebase,%eindex,s),%r1d  ; 0x67: the 32-bit sum, zero-extended
//	lea (%r1,%r2),%r1
//	the instruction with (%r1)
//	mov %gs:save2,%r2; mov %gs:save,%r1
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
	r2      int // the second scratch register of an addr32 form (two: it has one)
	two     bool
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
	// A %gs trampoline (gsTramp, ADR 0086) of the offset gsOff: the rest of the fields are unused.
	gsTramp bool
	gsOff   int32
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
	r2 := -1
	if raw.addr32 {
		if r2, ok = raw.pickScratch(1<<r1, true); !ok {
			return nil, false
		}
	}
	w0 := list[a].off
	v := &fsVeneer{r1: r1, r2: r2, two: r2 >= 0, fsO: uint32(list[s].off - w0), winLen: uint32(list[b].off + list[b].n - w0)}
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
	seg := stubasm.TebFS
	if raw.gs {
		seg = stubasm.TebGS
	}
	use := raw // the instruction's operand as the veneer emits it
	if raw.addr32 {
		// The address is the 32-bit sum, then the segment base is added; both without
		// touching the flags, which takes a second register.
		c = append(c, gsMov(false, r2, stubasm.TebSave2)...)
		v.saved = uint32(len(c))
		c = append(c, gsMov(true, r2, seg)...)
		c = append(c, gsLea32(r1, &raw)...)
		c = append(c, gsLeaAdd(r1, r2)...)
		use.base, use.index, use.scale, use.disp = r1, -1, 0, 0
	} else {
		v.saved = uint32(len(c))
		c = append(c, gsMov(true, r1, seg)...)
	}
	if raw.base >= 0 && !raw.addr32 {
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
		load := use
		load.opc, load.reg, load.rex = []byte{0x8B}, byte(r1&7), 0x48|byte(r1>>3)<<2
		c = append(c, load.emit(r1)...)
		if v.two {
			c = append(c, gsMov(true, r2, stubasm.TebSave2)...)
		}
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
	c = append(c, use.emit(r1)...)
	v.restore = uint32(len(c))
	if v.two {
		c = append(c, gsMov(true, r2, stubasm.TebSave2)...)
	}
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

// ---- %gs: calls and jumps through the Thread (ADR 0086) -----------------------------

// hasGSPrefix reports whether the instruction at the start of b has a %gs segment
// prefix among its legacy prefixes.
func hasGSPrefix(b []byte) bool {
	for i := 0; i < len(b) && i < 14; i++ {
		switch c := b[i]; {
		case c == 0x65:
			return true
		case c == 0x66 || c == 0x67 || c == 0xF0 || c == 0xF2 || c == 0xF3 || c == 0x2E || c == 0x36 || c == 0x3E || c == 0x26 || c == 0x64 || c >= 0x40 && c <= 0x4F:
		default:
			return false
		}
	}
	return false
}

// gsTrampMax bounds the offsets that get an in-place call: ART's Thread fields and
// entrypoints, a few thousand bytes (one trampoline and slot of 8+48 bytes each).
const gsTrampMax = 0x8000

// gsInPlace recognises `call *%gs:disp32` (65 ff 14 25 d32) and `jmp *%gs:disp32`
// (65 ff 24 25 d32), 8 bytes, and returns the displacement. Only 8-aligned offsets
// in [0, gsTrampMax) take the in-place form (each distinct one costs a trampoline).
func gsInPlace(b []byte) (off int32, ok bool) {
	if len(b) != 8 || b[0] != 0x65 || b[1] != 0xFF || (b[2] != 0x14 && b[2] != 0x24) || b[3] != 0x25 {
		return 0, false
	}
	off = int32(binary.LittleEndian.Uint32(b[4:]))
	return off, off >= 0 && off < gsTrampMax && off&7 == 0
}

// gsInPlaceBytes is the 8 bytes that replace a call or jmp of gsInPlace: a nop
// first, so that the return address a call pushes is the original next
// instruction (ART's stack maps match exact return PCs), then `call|jmp *slot`.
func gsInPlaceBytes(orig []byte, slot uint32) []byte {
	b := []byte{0x90, 0xFF, orig[2], 0x25}
	return binary.LittleEndian.AppendUint32(b, slot)
}

// Offsets in a trampoline of the instructions a thread can be stopped at.
const (
	gsTrampLoad = 9  // mov %gs:TebGS,%rbx: rbx is in the save slot
	gsTrampJmp  = 34 // jmp *%gs:save: the target is in the save slot
	gsTrampLen  = 42
)

// gsTramp is the shared trampoline of one offset: it loads the target the Thread
// holds at off from the guest's %gs base and jumps to it with every register as
// the guest had it (rbx is saved in the TEB meanwhile). A call has pushed its
// return address already; a jmp has none to push.
//
//	mov %rbx,%gs:TebSave
//	mov %gs:TebGS,%rbx
//	mov off(%rbx),%rbx
//	xchg %rbx,%gs:TebSave
//	jmp *%gs:TebSave
func gsTramp(off int32) []byte {
	c := gsMov(false, 3, stubasm.TebSave)
	c = append(c, gsMov(true, 3, stubasm.TebGS)...)
	c = append(c, 0x48, 0x8B, 0x9B)
	c = binary.LittleEndian.AppendUint32(c, uint32(off))
	c = append(c, 0x65, 0x48, 0x87, 0x1C, 0x25)
	c = binary.LittleEndian.AppendUint32(c, stubasm.TebSave)
	c = append(c, 0x65, 0xFF, 0x24, 0x25)
	return binary.LittleEndian.AppendUint32(c, stubasm.TebSave)
}

// gsBadEncoding reports whether the %gs-prefixed instruction b (decoded as op) is
// one no CPU runs or no compiler emits: a second segment override, a lock prefix
// on an instruction that cannot take one (#UD, as in `67 f0 65 48 8b ..`), or a
// string instruction. Such bytes are data (ADR 0086 amendment, clause 2).
func gsBadEncoding(b []byte, op x86asm.Op) bool {
	segs, lock := 0, false
prefixes:
	for _, c := range b {
		switch {
		case c == 0x26 || c == 0x2E || c == 0x36 || c == 0x3E || c == 0x64 || c == 0x65:
			segs++
		case c == 0xF0:
			lock = true
		case c == 0x66 || c == 0x67 || c == 0xF2 || c == 0xF3:
		default:
			break prefixes
		}
	}
	if segs > 1 {
		return true
	}
	switch op {
	case x86asm.MOVSB, x86asm.MOVSW, x86asm.MOVSD, x86asm.MOVSQ, x86asm.CMPSB, x86asm.CMPSW, x86asm.CMPSD, x86asm.CMPSQ,
		x86asm.STOSB, x86asm.STOSW, x86asm.STOSD, x86asm.STOSQ, x86asm.LODSB, x86asm.LODSW, x86asm.LODSD, x86asm.LODSQ,
		x86asm.SCASB, x86asm.SCASW, x86asm.SCASD, x86asm.SCASQ, x86asm.INSB, x86asm.INSW, x86asm.INSD,
		x86asm.OUTSB, x86asm.OUTSW, x86asm.OUTSD:
		return true
	case x86asm.ADD, x86asm.ADC, x86asm.AND, x86asm.BTC, x86asm.BTR, x86asm.BTS, x86asm.CMPXCHG, x86asm.CMPXCHG8B,
		x86asm.CMPXCHG16B, x86asm.DEC, x86asm.INC, x86asm.NEG, x86asm.NOT, x86asm.OR, x86asm.SBB, x86asm.SUB,
		x86asm.XOR, x86asm.XADD, x86asm.XCHG:
		return false
	}
	return lock
}

// gsAbsForm reports whether the %gs instruction b addresses an absolute offset, no
// base or index register: `%gs:disp32` through a SIB without base and index, or a
// moffs form. That is how ART's code generator and nterp reach the Thread (ADR
// 0086 amendment, clause 4).
func gsAbsForm(b []byte) bool {
	if r, ok := parseFS(b); ok {
		return r.base < 0 && r.index < 0 && !r.addr32
	}
	for i, c := range b {
		switch {
		case c == 0x65 || c == 0x66 || c >= 0x40 && c <= 0x4F:
			continue
		case c >= 0xA0 && c <= 0xA3:
			return i > 0
		}
		return false
	}
	return false
}
