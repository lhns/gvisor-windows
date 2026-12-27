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

package verifier

// What the path-sensitive run needs of the equations: bpf_equations_hash,
// bpf_fast_forward_xregs, bpf_steps_are_constant and note_trips_left of
// kernel/bpf/equation_join.c at Linux a79543c1.

import (
	"gvisor.dev/gvisor/pkg/ebpf"
)

// equationsHash is bpf_equations_hash: which xregs of xregs in frame fr have
// one sym, and how does one give the other? The kernel hashes with jhash, here
// the hash is any mix of the same inputs.
func (e *env) equationsHash(st *verifierState, fr uint32, xregs *xmask, bits int) uint64 {
	var hash uint64
	first := map[uint32]*xregEquation{}
	for i := range st.equations.xregEqs {
		xe := &st.equations.xregEqs[i]
		if uint32(xe.xreg>>32) != fr || int(uint32(xe.xreg)) >= bits || !xregs.has(int(uint32(xe.xreg))) {
			continue
		}
		f, ok := first[xe.sym]
		if !ok {
			first[xe.sym] = xe
			continue
		}
		var h hasher = hasher(hash)
		h.add(f.xreg)
		h.add(xe.xreg)
		h.add(uint64(f.coef))
		h.add(uint64(xe.coef))
		h.add(uint64(f.coef)*xe.off - uint64(xe.coef)*f.off)
		hash = uint64(h)
	}
	return hash
}

// fastForwardXregs is bpf_fast_forward_xregs: some xregs of cur moved since
// old. Note them in iv, move them factor times as far.
func (e *env) fastForwardXregs(old, cur *verifierState, factor uint64, iv *xmask) {
	f := cur.frame[cur.curframe]
	cnt := maxExtReg + len(f.stack)
	top := f.topLoop().loop
	e.addCost(uint64(cnt), costCopy)
	for x := 0; x < cnt; x++ {
		xreg := makeXreg(cur.curframe, uint32(x))
		a, _, _ := e.findVarBounds(old, xreg)
		b, reg, isPtr := e.findVarBounds(cur, xreg)
		if a == nil || b == nil || a.r64.size != b.r64.size || a.r64.base == b.r64.base ||
			top.nonlinearXregs.has(x) {
			continue
		}
		iv.set(x)
		e.moveBounds(b, reg, isPtr, (b.r64.base-a.r64.base)*factor)
		if factor != 0 {
			e.equationsForgetXreg(cur, xreg)
		}
	}
}

// stepOfXreg is step_of_xreg: how far xregno moved since the saved trip.
func (e *env) stepOfXreg(en *loopStackEntry, header *verifierState, iv *xmask, xregno int) uint64 {
	if !iv.has(xregno) {
		return 0
	}
	xreg := makeXreg(e.curState.curframe, uint32(xregno))
	a, _, _ := e.findVarBounds(e.curState, xreg)
	b, _, _ := e.findVarBounds(header, xreg)
	if a == nil || b == nil {
		return 0
	}
	return a.r64.base - b.r64.base
}

// skipWraps is skip_wraps: an xreg of xregs passes a multiple of 2^31 if it
// moves factor times as far.
func (e *env) skipWraps(en *loopStackEntry, header *verifierState, xregs *xmask, factor uint64) bool {
	for n := 0; n < maskWords*64; n++ {
		if !xregs.has(n) {
			continue
		}
		s, _, isPtr := e.findVarBounds(e.curState, makeXreg(e.curState.curframe, uint32(n)))
		if s == nil {
			continue
		}
		x := s.r64
		off := e.stepOfXreg(en, header, xregs, n) * factor
		end := x.base + x.size
		if !isPtr && ((x.base^(x.base+off))|(end^(end+off)))>>31 != 0 {
			return true
		}
	}
	return false
}

// keepsConstantStep is keeps_constant_step: if the operand has a constant
// step, the result has one too. prev: in the same block. wraps: the low 32
// bits of the result can wrap.
func keepsConstantStep(in, prev *ebpf.Insn, wraps bool, ldimm64 bool) bool {
	class, op := in.Op&7, in.Op&0xf0
	if ldimm64 {
		return true
	}
	if class != ebpf.ClassALU64 && (class != ebpf.ClassALU || wraps) {
		return false
	}
	if op == ebpf.OpMOV {
		return in.Off == 0 || (!wraps && in.Off == 32)
	}
	if in.Op&ebpf.SrcX != 0 {
		return false
	}
	if op == ebpf.OpADD || op == ebpf.OpSUB {
		return true
	}
	// x <<= 32; x >>= 32;
	return !wraps && in.Imm == 32 &&
		(op == ebpf.OpLSH || ((op == ebpf.OpRSH || op == ebpf.OpARSH) && prev != nil && prev.Imm == 32 &&
			prev.Op == ebpf.ClassALU64|ebpf.OpLSH && prev.Dst == in.Dst))
}

// stepsAreConstant is bpf_steps_are_constant: two trips gave the steps. Does
// each trip add the same constant to the operands of the jump on the iv, and
// to iv? The code shows it, or a pass saw it at the header.
//
//	i += 1; x = (u32)i;		yes
//	sum += i; x = n / i;		no
//	a = b; b = 0;			no, if a moved and b did not
//
// infinite: above 2^32 trips. Only the jump counts, and 32-bit insns wrap.
// factor: of the skip. If a 32-bit insn wraps in it, the upper half of its
// result has no step. aux->zext_dst of the source is true for every ALU32
// insn here, so insn_wraps is infinite || wraps.
func (e *env) stepsAreConstant(en *loopStackEntry, iv *xmask, infinite bool, factor uint64) bool {
	header := en.headerState.st
	l := en.loop
	notLinear := *iv
	notLinear.andNot(&l.linearXregs)
	wraps := e.skipWraps(en, header, &notLinear, factor)
	var noStep, newStep uint16
	var steps [maxExtReg]uint64
	for {
		lastRound := noStep
		e.addCost(uint64(l.nrInsns), costScan)
		for n := 0; n < maxExtReg; n++ {
			steps[n] = e.stepOfXreg(en, header, iv, n)
		}
		var prev *ebpf.Insn
		for n := l.header; n >= 0 && e.insnIsInLoop(l, n); n = e.flow.insnAfter[n] {
			in := decodeInsn(&e.raw[n])
			if e.flow.bbStarts[n] {
				newStep = 0
				prev = nil
			}
			usesNoStep := e.useRegs[n] & noStep &^ newStep
			if n == int(en.ivJumpIdx) && usesNoStep&^e.constRegMask[n] != 0 {
				return false
			}
			slot := slotOfInsn(in)
			insnWraps := infinite || wraps
			var hasStep bool
			if slot == 0 {
				hasStep = keepsConstantStep(in, prev, insnWraps, isLdimm64(&e.raw[n]))
			} else {
				hasStep = e.liveStack[l.header]&(1<<xregToSpi(slot)) != 0 &&
					!notLinear.has(int(slot)) && (!insnWraps || in.Op&0x18 == ebpf.SizeDW)
			}
			// a copy that the run made has the step of its source
			if hasStep && e.seen[n] && e.defRegs[n]&^e.useRegs[n] != 0 {
				switch {
				case slot != 0:
					steps[in.Dst] = e.stepOfXreg(en, header, iv, int(slot))
				case e.useRegs[n] != 0:
					steps[in.Dst] = steps[in.Src]
				default:
					steps[in.Dst] = 0
				}
			}
			newStep |= e.defRegs[n]
			if !hasStep || usesNoStep != 0 {
				newStep &^= e.defRegs[n]
				noStep |= e.defRegs[n]
			}
			prev = in
		}
		for n := 0; n < maxExtReg; n++ {
			if iv.has(n) && steps[n] != e.stepOfXreg(en, header, iv, n) {
				noStep |= 1 << n
			}
		}
		if noStep == lastRound {
			break
		}
	}
	for i := 0; i <= ebpf.RegFP; i++ {
		if noStep&(1<<i) == 0 {
			notLinear[0] &^= 1 << i
		}
	}
	return infinite || notLinear.empty()
}

// noteTripsLeft is note_trips_left: a path-sensitive run has no equations for
// the trip index. Two trips give the step.
func (e *env) noteTripsLeft(en *loopStackEntry, x *scalar, op uint8, jmp32 bool, bound *scalar, isBodyJump bool) {
	value := x.r64.base
	size := x.r64.size
	if jmp32 {
		value, size = uint64(x.r32.base), uint64(x.r32.size)
	}
	step := int64(value - en.ivPrev)
	if jmp32 {
		step = int64(int32(uint32(value) - uint32(en.ivPrev)))
	}
	if en.ivJumpIdx != 0 && int(en.ivJumpIdx) != e.insnIdx {
		return
	}
	farEnd := value
	if step >= 0 {
		farEnd += size
	}
	if en.ivJumpIdx != 0 {
		en.tripsLeft = 0
		if step != 0 {
			en.tripsLeft = computeTripCount(step, &farEnd, op, jmp32, *bound)
		}
	}
	if en.ivJumpIdx != 0 && step != 0 && isBodyJump && en.tripsLeft == 0 {
		op = bpfRevOpcode(op)
		en.tripsLeft = computeTripCount(step, &farEnd, op, jmp32, *bound)
	}
	en.ivJumpIdx = uint32(e.insnIdx)
	en.ivPrev = value
	// the jump moves the other end of the bound
	op = bpfSignedOpcode(op)
	if jmp32 {
		en.exitThreshold = uint64(bound.r32.base)
	} else {
		en.exitThreshold = bound.r64.base
	}
	if op != ebpf.OpJSGT && op != ebpf.OpJSGE && (op != ebpf.OpJNE || step <= 0) {
		if jmp32 {
			en.exitThreshold += uint64(bound.r32.size)
		} else {
			en.exitThreshold += bound.r64.size
		}
	}
	if jmp32 {
		en.exitThreshold = uint64(uint32(en.exitThreshold))
	}
}
