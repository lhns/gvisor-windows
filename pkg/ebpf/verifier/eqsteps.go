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

// The steps of a loop and the guess of its first trips: "Steps" and
// bpf_guess_first_trips of kernel/bpf/equation_join.c at Linux a79543c1.
//
// Not here (stage 4c, the path-sensitive run): bpf_steps_are_constant,
// bpf_fast_forward_xregs, note_trips_left.

import (
	"math"

	"gvisor.dev/gvisor/pkg/ebpf"
)

const (
	originConst = math.MaxUint16 - 1
	originNone  = math.MaxUint16
)

// origin is struct origin: the value that xregno has at the header, plus off.
type origin struct {
	off, step int64
	xregno    uint16
	exact     bool // on all paths
	changed   bool // by more than a constant, or not on all paths
	shifted   bool // by 32 bits, to truncate
	low32     bool // the high bits are 0, or
	sext      bool // copies of the sign
}

var noOrigin = origin{xregno: originNone}

// stepAt is one element of bpf_loop_steps.at.
type stepAt struct {
	insnIdx uint32
	op      [2]origin
}

// loopSteps is struct bpf_loop_steps.
type loopSteps struct {
	changedXregs, nonlinearXregs, sumXregs xmask // sums, and the last values of ivs
	jumpCnt, cnt                           uint32
	// the operands of the jumps that leave the loop, then the xregs that move
	at []stepAt
}

// scan is struct scan.
type scan struct {
	e       *env
	steps   *loopSteps
	xregs   [maxBPFXreg]origin
	before  [maxBPFXreg]origin // the writes off the spine
	written xmask
	onSpine bool
}

func constOrigin(v int64) origin { return origin{off: v, xregno: originConst, exact: true} }

func truncateOrigin(x origin, sext bool) origin {
	x.low32 = x.xregno != originConst
	x.sext = sext
	if !x.low32 {
		x.off = int64(extendLow32(uint64(x.off), sext))
	}
	return x
}

// originRank: the result of an insn has the origin that changes most.
func (s *scan) originRank(x *origin) int {
	if x.xregno >= originConst {
		return 0
	}
	return 1 + b2i(s.steps.changedXregs.has(int(x.xregno)))
}

func (s *scan) aluOrigin(in *ebpf.Insn) origin {
	dst, src := s.xregs[in.Dst], constOrigin(int64(in.Imm))
	op := in.Op & 0xf0

	if in.Op&ebpf.SrcX != 0 {
		src = s.xregs[in.Src]
	}
	if op == ebpf.OpMOV && (in.Off == 0 || in.Off == 32) {
		if in.Off != 0 {
			return truncateOrigin(src, true)
		}
		return src
	}
	if op == ebpf.OpMOV {
		dst = noOrigin
	}
	shiftOp := op == ebpf.OpLSH
	if dst.shifted {
		shiftOp = op == ebpf.OpRSH || op == ebpf.OpARSH
	}
	if src.xregno == originConst && src.off == 32 && in.Op&7 == ebpf.ClassALU64 && shiftOp {
		dst.shifted = !dst.shifted
		if dst.shifted {
			return dst
		}
		return truncateOrigin(dst, op == ebpf.OpARSH)
	}
	if s.originRank(&dst) < s.originRank(&src) {
		dst, src = src, dst
		dst.exact = dst.exact && op == ebpf.OpADD
	}
	if op == ebpf.OpADD {
		dst.off += src.off
	} else {
		dst.off -= src.off
	}
	dst.exact = dst.exact && (op == ebpf.OpADD || op == ebpf.OpSUB) && !dst.shifted && !src.shifted &&
		src.xregno == originConst && src.exact
	dst.changed = dst.changed || !dst.exact
	if dst.xregno < originConst || dst.exact {
		return dst
	}
	return noOrigin
}

func (s *scan) writeOrigin(xregno uint32, v origin) {
	before := &s.before[xregno]
	s.e.addCost(1, costCopy)
	if !s.onSpine && !s.written.has(int(xregno)) {
		s.written.set(int(xregno))
		*before = s.xregs[xregno]
	}
	before.changed = before.changed || (v.xregno == before.xregno && (v.changed || v.off != before.off))
	s.xregs[xregno] = v
}

// mergeOrigins: paths meet. Some of them went around the writes.
func (s *scan) mergeOrigins() {
	for i := 0; i < maxBPFXreg; i++ {
		if !s.written.has(i) {
			continue
		}
		s.e.addCost(1, costCopy)
		old, nw := &s.before[i], &s.xregs[i]
		if old.xregno == nw.xregno && old.off == nw.off && old.exact && nw.exact && old.shifted == nw.shifted {
			continue
		}
		if nw.xregno >= originConst {
			nw.xregno = old.xregno
		}
		nw.changed = nw.changed || old.changed
		nw.exact = false
	}
	if s.onSpine {
		s.written = xmask{}
	}
}

// slotOfInsn: the slot that insn fills from or spills to. 0 if there is none.
func slotOfInsn(in *ebpf.Insn) uint32 {
	class := in.Op & 7
	base := in.Dst
	if class == ebpf.ClassLDX {
		base = in.Src
	}
	size := in.Op & 0x18
	if class != ebpf.ClassLD && class <= ebpf.ClassSTX && base == ebpf.RegFP && in.Off < 0 &&
		in.Off%regSize == 0 && -int(in.Off) <= stackLimit && in.Op&0xe0 != 0xc0 &&
		(size == ebpf.SizeW || size == ebpf.SizeDW) {
		return spiToXreg(-int(in.Off)/regSize - 1)
	}
	return 0
}

func (s *scan) scanInsn(idx int) {
	e := s.e
	in := decodeInsn(&e.raw[idx])
	value := noOrigin
	slot := slotOfInsn(in)
	class := in.Op & 7

	if class == ebpf.ClassALU || class == ebpf.ClassALU64 {
		value = s.aluOrigin(in)
	} else if slot != 0 {
		switch class {
		case ebpf.ClassST:
			value = constOrigin(int64(in.Imm))
		case ebpf.ClassLDX:
			value = s.xregs[slot]
		default:
			value = s.xregs[in.Src]
		}
	}
	if class == ebpf.ClassALU || (slot != 0 && in.Op&0x18 == ebpf.SizeW) {
		value = truncateOrigin(value, class == ebpf.ClassLDX && in.Op&0xe0 == 0x80)
	}
	if slot != 0 && class != ebpf.ClassLDX {
		s.writeOrigin(slot, value)
		return
	}
	def := e.defRegs[idx]
	for i := uint32(0); i < ebpf.RegFP; i++ {
		if def&(1<<i) != 0 {
			s.writeOrigin(i, value)
		}
	}
	for i := 0; i < maxStackSlots && i < 64; i++ {
		if e.mayWrite[idx]&(1<<i) != 0 {
			s.writeOrigin(spiToXreg(i), noOrigin)
		}
	}
}

// findStep: what one trip adds to the origin of op. False if that is not a constant.
func findStep(xregs *[maxBPFXreg]origin, op *origin) bool {
	end := op
	if op.xregno < originConst {
		end = &xregs[op.xregno]
	}
	if end == op {
		op.step = 0
	} else {
		op.step = end.off
	}
	return op.exact && !op.shifted && end.exact && !end.shifted && end.xregno == op.xregno
}

func isInvariant(xregs *[maxBPFXreg]origin, xregno uint32) bool {
	return uint32(xregs[xregno].xregno) == xregno && xregs[xregno].exact && xregs[xregno].off == 0
}

// scanLoop: the spine is the insns that each trip runs once. Follow the xregs
// along it:
//
//	header -> a -> b -> ... -> back edge	on the spine:  x = x at the header + constant
//	           `-> c -'			off the spine: a write makes x inexact
func (s *scan) scanLoop(l *loop, live *xmask, spine []int, top int) {
	e := s.e
	h := l.header
	consts := e.constRegMask[h]
	steps := s.steps
	prev := -1

	e.addCost(uint64(l.nrInsns)+maxBPFXreg, costXreg)
	s.written = xmask{}
	steps.cnt = 0
	for i := 0; i < maxBPFXreg; i++ {
		if live.has(i) {
			s.xregs[i] = origin{xregno: uint16(i), exact: true}
		} else {
			s.xregs[i] = noOrigin
		}
	}
	for i := 0; i < ebpf.RegFP; i++ {
		if consts&(1<<i) != 0 {
			s.xregs[i] = constOrigin(int64(e.constRegVals[h][i]))
		}
	}
	n := h
	for n >= 0 && (n == h || e.insnIsInLoop(l, n)) && !e.overLimitNow() {
		in := decodeInsn(&e.raw[n])
		s.onSpine = top != 0 && spine[top-1] == n
		if s.onSpine {
			top--
		}
		s.onSpine = s.onSpine && e.loopAtIndex(n) == h
		if n != h && (e.idoms[n] != prev || e.loopAtIndex(n) != e.loopAtIndex(prev)) {
			s.mergeOrigins()
		}
		if s.onSpine && e.insnLeavesLoop(h, n) {
			a := &steps.at[steps.cnt]
			a.insnIdx = uint32(n)
			a.op[0] = s.xregs[in.Dst]
			if in.Op&ebpf.SrcX != 0 {
				a.op[1] = s.xregs[in.Src]
			} else {
				a.op[1] = constOrigin(int64(in.Imm))
			}
			steps.cnt++
		}
		s.scanInsn(n)
		prev = n
		n = e.flow.insnAfter[n]
	}
	s.mergeOrigins()
	for i := 0; i < maxBPFXreg; i++ {
		if live.has(i) {
			if isInvariant(&s.xregs, uint32(i)) {
				steps.changedXregs[i/64] &^= 1 << (i % 64)
			} else {
				steps.changedXregs.set(i)
			}
		}
	}
}

// loopSpineEnd is bpf_loop_spine_end: the last insn that dominates all back
// edges of l.
func (e *env) loopSpineEnd(l *loop) int {
	n := l.backedges[0].from
	for _, b := range l.backedges[1:] {
		n = e.idomsIntersect(n, b.from)
	}
	return n
}

// findSteps is find_steps.
func (e *env) findSteps(l *loop) error {
	h := l.header
	var live xmask
	var spine []int
	top, jumps := 0, 0

	lr := e.liveRegsBefore[h] &^ e.constRegMask[h] & 0x3ff
	for i := 0; i < ebpf.RegFP; i++ {
		if lr&(1<<i) != 0 {
			live.set(i)
		}
	}
	for i := 0; i < 64; i++ {
		if e.liveStack[h]&(1<<i) != 0 {
			live.set(int(spiToXreg(i)))
		}
	}
	for n := e.loopSpineEnd(l); n >= 0 && top < int(l.nrInsns); {
		spine = append(spine, n)
		top++
		if e.insnLeavesLoop(h, n) {
			jumps++
		}
		if n == h {
			n = -1
		} else {
			n = e.idoms[n]
		}
	}
	steps := &loopSteps{at: make([]stepAt, jumps+live.weight())}
	sc := &scan{e: e, steps: steps}
	// the second scan knows which xregs change
	for i := 0; i < 2; i++ {
		sc.scanLoop(l, &live, spine, top)
	}
	if err := e.checkLimits(); err != nil {
		return err
	}
	// keep the jumps that compare an iv with a bound
	for i := uint32(0); i < steps.cnt; i++ {
		a := &steps.at[i]
		if findStep(&sc.xregs, &a.op[0]) && findStep(&sc.xregs, &a.op[1]) &&
			(a.op[0].step == 0) != (a.op[1].step == 0) {
			steps.at[steps.jumpCnt] = *a
			steps.jumpCnt++
		}
	}
	steps.cnt = steps.jumpCnt
	for i := 0; i < maxBPFXreg; i++ {
		if !live.has(i) {
			continue
		}
		op := sc.xregs[i]
		if int(op.xregno) != i || !op.exact {
			steps.nonlinearXregs.set(i)
		}
		if op.xregno >= originConst {
			continue
		}
		if (op.changed && !isInvariant(&sc.xregs, uint32(op.xregno))) ||
			(!op.changed && int(op.xregno) != i && findStep(&sc.xregs, &op) && op.step != 0) {
			steps.sumXregs.set(i)
		} else if int(op.xregno) == i && findStep(&sc.xregs, &op) && op.step != 0 {
			steps.at[steps.cnt].op[0] = op
			steps.cnt++
		}
	}
	l.steps = steps
	return nil
}

// originBounds returns the bounds of an origin's xreg.
func (e *env) originBounds(st *verifierState, op *origin) (*scalar, *regState, bool) {
	return e.findVarBounds(st, makeXreg(st.curframe, uint32(op.xregno)))
}

// tripsBySteps: in how many trips does the jump at idx stay in the loop?
func (e *env) tripsBySteps(st *verifierState, l *loop, idx int, op *[2]origin) uint64 {
	in := decodeInsn(&e.raw[idx])
	i := b2i(op[0].step == 0)
	cond := loopCondOpcode(in, e.insnIsInLoop(l, idx+int(in.Off)+1), i)
	var isPtr [2]bool
	var bound, off scalar

	iv, _, p := e.originBounds(st, &op[i])
	isPtr[0] = p
	if iv == nil {
		return math.MaxUint64
	}
	scalarSetConst(&bound, uint64(op[1-i].off))
	if op[1-i].xregno != originConst {
		s, _, p := e.originBounds(st, &op[1-i])
		isPtr[1] = p
		if s == nil {
			return math.MaxUint64
		}
		off = bound
		scalarAdd(&bound, s, &off)
		scalarBoundsSync(&bound)
	}
	// it needs the first trip, see addDistanceEquation()
	if cond == ebpf.OpJNE && (iv.r64.size != 0 || bound.r64.size != 0) {
		return 0
	}
	if iv.r64.size != 0 || isPtr[0] != isPtr[1] {
		return math.MaxUint64
	}
	x := iv.r64.base + uint64(op[i].off)
	if op[i].low32 {
		x = extendLow32(x, op[i].sext)
	}
	return computeTripCount(op[i].step, &x, cond, in.Op&7 == ebpf.ClassJMP32, bound)
}

func (e *env) moveBounds(s *scalar, reg *regState, isPtr bool, off uint64) {
	var step scalar
	scalarSetConst(&step, off)
	scalarAdd(s, s, &step)
	// see refinePtr()
	if isPtr {
		e.blurFarOffset(reg)
	} else {
		scalarBoundsSync(s)
	}
}

// moveBySteps makes st the state that the steps give for the next trip.
func (e *env) moveBySteps(st *verifierState, steps *loopSteps) bool {
	for i := steps.jumpCnt; i < steps.cnt; i++ {
		op := &steps.at[i].op[0]
		s, reg, isPtr := e.originBounds(st, op)
		if s == nil || reg == nil || (isPtr && op.low32) || typeIsPktPointer(reg.typ) {
			return false
		}
		e.moveBounds(s, reg, isPtr, uint64(op.step))
		last := s.r64.base + s.r64.size
		if op.low32 && s.r64.size == 0 {
			scalarSetConst(s, extendLow32(last, op.sext))
		} else if op.low32 && (s.r64.size > math.MaxUint32 || extendLow32(last, op.sext) != last ||
			extendLow32(s.r64.base, op.sext) != s.r64.base) {
			return false
		}
		if xe := findXregEquation(&st.equations, makeXreg(st.curframe, uint32(op.xregno))); xe != nil {
			xe.off += uint64(op.step)
		}
	}
	f := st.curFunc()
	f.topLoop().trip++
	e.equationsNextTrip(st, len(f.loopStack)-1)
	return true
}

// xregsArePartitioned is bpf_xregs_are_partitioned: did a partition ask for the
// value or the type of one of xregs in frame fr?
func (e *env) xregsArePartitioned(st *verifierState, fr uint32, xregs *xmask) bool {
	p := e.prec
	if p == nil || !p.have {
		return false
	}
	n := min(maskWords*64, maxExtReg+len(st.frame[fr].stack))
	types := p.typeApart[st.insnIdx].below(n)
	ctl := p.control[st.insnIdx].below(n)
	return xregs.intersects(&types) || xregs.intersects(&ctl)
}

// guessFirstTrips is bpf_guess_first_trips: st starts the leftover of l. Two
// trips show the steps and the thresholds. If the code shows them, join st with
// what these trips possibly give, and check the body once:
//
//	i = 0  ->  i = 0, 150  ->  i = 0..450, i = 150 * k
//
// A wrong guess can cause an error or may_goto. Then it is not used again.
// Returns 1 if st grew.
func (e *env) guessFirstTrips(st *verifierState, l *loop) (int, error) {
	top := st.curFunc().topLoop()
	trips := uint64(math.MaxUint64)

	if e.eq == nil || !e.bypassSpecV1 || st.speculative || st.equations.infeasible || top == nil ||
		top.loop != l || l.noFirstTripsGuess || l.irreducible || l.overflow || top.tripIndex.r64.size != 0 {
		return 0, nil
	}
	if l.steps == nil {
		if err := e.findSteps(l); err != nil {
			return 0, err
		}
	}
	steps := l.steps
	if e.xregsArePartitioned(st, st.curframe, &steps.changedXregs) {
		return 0, nil
	}
	// only two trips show how a sum goes with the ivs, if its start is known
	for i := 0; i < maxBPFXreg; i++ {
		if !steps.sumXregs.has(i) {
			continue
		}
		xreg := makeXreg(st.curframe, uint32(i))
		s, _, _ := e.findVarBounds(st, xreg)
		if s != nil && (s.r32.size != math.MaxUint32 || findXregEquation(&st.equations, xreg) != nil) {
			return 0, nil
		}
	}
	for i := uint32(0); i < steps.jumpCnt; i++ {
		trips = min(trips, e.tripsBySteps(st, l, int(steps.at[i].insnIdx), &steps.at[i].op))
	}
	if trips == 0 || trips > maxTrips {
		return 0, nil
	}
	top.exitThreshold = top.tripIndex.r64.base + trips
	e.addIvThreshold(l, int64(top.exitThreshold), 1, thresholdExitJump, math.MaxUint32)
	grew := 0
	for i := uint64(0); i < min(trips, 2); i++ {
		next := copyVerifierState(st)
		if !e.moveBySteps(next, steps) {
			break
		}
		if err := e.statesJoin(st, next, l, true); err != nil {
			return 0, err
		}
		e.extraValues = true
		l.nonlinearXregs.or(&steps.nonlinearXregs)
		grew = 1
	}
	return grew, nil
}
