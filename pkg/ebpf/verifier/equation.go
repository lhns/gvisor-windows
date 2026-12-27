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

// The equations of a state: kernel/bpf/equation.c and equation.h at Linux
// a79543c1 (struct bpf_equations is in include/linux/bpf_verifier.h).
//
// Each state has a table of equations. An equation relates two or three numbers.
//
//	xreg = coef * sym + off              r2 = 4 * sym0 + 8
//	sym  = coef * sym + coef * sym + off (sum)  sym2 = sym0 + sym1
//	sym  = what an insn makes of two exprs (op) sym3 = (sym2 + 7) & 0xf8
//
// An xreg is a register, a stack slot or the trip index of a loop. A sym is a
// number that the program had or could have had.
//
// Differences from the C: the tables are Go slices (no shared allocation, no
// capacity: bpf_grow_array and realloc_equations are append), the memory
// that the state is charged for is the length of the tables. One frame is
// used, but an xreg keeps its frame number.

import (
	"math"
	"math/bits"

	"gvisor.dev/gvisor/pkg/ebpf"
)

const (
	varSym  = uint64(1) << 63
	varNone = ^uint64(0)
	noSym   = ^uint32(0)

	// maxBPFXreg is MAX_BPF_XREG (maxExtReg and maxStackSlots are in precision.go).
	maxBPFXreg = maxExtReg + maxStackSlots
	// xregTrip is BPF_XREG_TRIP: the trip index of the loops of a frame.
	xregTrip = maxBPFXreg
)

func xregIsSlot(xregno uint32) bool { return xregno >= maxExtReg }
func spiToXreg(spi int) uint32      { return uint32(maxExtReg + spi) }
func xregToSpi(xregno uint32) int   { return int(xregno) - maxExtReg }

// makeXreg is bpf_xreg.
func makeXreg(frameno, xregno uint32) uint64 { return uint64(frameno)<<32 | uint64(xregno) }

// expr is coef * var + off. A constant has no var and coef == 0.
type expr struct {
	coef int64
	off  uint64
	vr   uint64
}

// xregEquation is struct bpf_xreg_equation: xreg = coef * sym + off. The table is
// sorted by xreg.
type xregEquation struct {
	xreg  uint64
	coef  int64
	off   uint64
	sym   uint32
	isPtr bool // the number is the offset of a pointer
}

// symEquation is struct bpf_sym_equation.
//
// A sum: 0 = coef[0] * sym[0] + coef[1] * sym[1] + coef[2] * sym[2] + off, coef[0] is -1.
// An op: sym[0] is what insnIdx makes of the operands, see rhsExpr(). coef[0] is 1.
type symEquation struct {
	coef    [3]int64
	sym     [3]uint32
	insnIdx int32 // that made the equation, -1 for a sum of a join or a clean-up
	off     uint64
	offSrc  uint64
}

// bpfEquations is struct bpf_equations.
type bpfEquations struct {
	xregEqs []xregEquation
	symEqs  []symEquation
	syms    []scalar

	normalized  bool // see normalizeEquations
	infeasible  bool // the equations cannot hold: the program does not get here
	needsRefine bool // widened: the equations are not applied, see bpf_flow_next()
	cleanSymCnt uint32
}

// equationPos is struct equation_pos (see findNextDiff).
type equationPos struct{ next, seenCnt uint32 }

// symScratch is struct sym_scratch: scratch data of a function about a sym.
type symScratch struct {
	useCnt       uint32 // equations that use it
	refinedSweep uint32 // propagate_bounds(): the sweep that has to look at its equations
	queuedSym    uint32 // propagate_bounds(): not of this sym. The queue of refined syms.
	firstUse     uint32 // see linkSymEquations
	newSymno     uint32
	determined   bool
	byOp         bool
	forgotten    bool // bpf_equations_join_forgets()
	inDataDeps   bool
	op           *symEquation // that makes it
	curExpr      expr         // check_equations(): its value in the other state
}

// eqEnv is struct bpf_equation_env.
type eqEnv struct {
	scratch    []symScratch
	useLinks   []uint32
	refinedCnt uint32

	// the insn that is checked and its operands
	insnIdx       int32
	operandExpr   [2]expr
	operandBounds [2]scalar
	hasExpr       [2]bool
	isPtr         [2]bool
	equationAdded bool
	divided       bool
	// the arguments of a call
	argExpr    [6]expr
	hasArgExpr uint8
	fillXreg   uint64
	fillBits   uint32
	// the operand of a jump and its bounds, see refineFromReg
	jumpExpr   expr
	jumpBounds scalar

	// equation_join.c
	joinState verifierState // it has equations and no frames
	phis      []joinPhi
	phiIndex  []uint32
}

func (e *env) scratchAt(sym uint32) *symScratch { return &e.eq.scratch[sym] }

// overLimit is over_limit: the pass is over its budget. It finds no more
// equations, a scan in a loop does not start.
func (e *env) overLimitNow() bool { return e.overLimit || e.checkLimits() != nil }

func varIsSym(v uint64) bool   { return v != varNone && v&varSym != 0 }
func varSymno(v uint64) uint32 { return uint32(v) }

func abs64(x int64) uint64 {
	if x < 0 {
		return -uint64(x)
	}
	return uint64(x)
}

func isPlusMinusOne(coef int64) bool { return coef == 1 || coef == -1 }

func makeExpr(coef int64, v uint64, off uint64) expr {
	if coef == 0 {
		v = varNone
	}
	return expr{coef, off, v}
}

func symExpr(coef int64, sym uint32, off uint64) expr { return makeExpr(coef, varSym|uint64(sym), off) }

func exprScale(x expr, coef int64, off uint64) expr {
	return makeExpr(x.coef*coef, x.vr, x.off*uint64(coef)+off)
}

// rhsExpr is rhs_expr: operand i on the right side.
func rhsExpr(se *symEquation, i int) expr {
	off := se.off
	if i != 0 {
		off = se.offSrc
	}
	return symExpr(se.coef[i+1], se.sym[i+1], off)
}

func (se *symEquation) isOp() bool { return se.coef[0] == 1 }

// findSymPos is find_sym_pos: the position of sym in se. 3 if it is not there.
func findSymPos(se *symEquation, sym uint32) int {
	for i := 0; i < 3; i++ {
		if se.sym[i] == sym {
			return i
		}
	}
	return 3
}

// Arithmetic

func lowBits(n uint32) uint64 {
	if n == 0 {
		return 0
	}
	return uint64(1)<<n - 1
}

func scalarIsUnknown(s *scalar) bool {
	return s.r64.size == math.MaxUint64 && s.r32.size == math.MaxUint32 && s.varOff.IsUnknown() &&
		s.step == 1
}

// scalarScale is scalar_scale.
func scalarScale(dst, src *scalar, coef int64) {
	r64, r32 := src.r64, src.r32
	coef32 := int32(coef)

	if coef == 1 {
		*dst = *src
		return
	}
	if coef&1 != 0 && scalarIsUnknown(src) {
		scalarSetUnknown(dst)
		return
	}
	*dst = *src
	scalarStepScale(dst, coef)
	dst.r64 = cnum64Unbounded
	dst.r32 = cnum32Unbounded
	if size, o := mulOverflowU64(abs64(coef), r64.size); !o && size != math.MaxUint64 {
		b := r64.base
		if coef < 0 {
			b += r64.size
		}
		dst.r64 = cnum64{uint64(coef) * b, size}
	}
	if size := uint64(abs64(int64(coef32))) * uint64(r32.size); size < math.MaxUint32 {
		b := r32.base
		if coef32 < 0 {
			b += r32.size
		}
		dst.r32 = cnum32{uint32(coef32) * b, uint32(size)}
	}
	dst.varOff = ebpf.TnumMul(ebpf.TnumConst(abs64(coef)), dst.varOff)
	if coef < 0 {
		dst.varOff = ebpf.TnumNeg(dst.varOff)
	}
}

// scalarAddScaled is scalar_add_scaled: dst = a + coef * b. It is not reduced,
// see scalar_add().
func scalarAddScaled(dst, a, b *scalar, coef int64) {
	var tmp scalar
	if scalarIsUnknown(a) || (coef&1 != 0 && scalarIsUnknown(b)) {
		scalarSetUnknown(dst)
		return
	}
	scalarScale(&tmp, b, coef)
	scalarAdd(dst, a, &tmp)
}

// scalarAddConst is scalar_add_const.
func scalarAddConst(dst *scalar, off uint64) {
	var tmp scalar
	if off == 0 || scalarIsUnknown(dst) {
		return
	}
	scalarSetConst(&tmp, off)
	scalarAdd(dst, dst, &tmp)
}

// scalarSetBelow is scalar_set_below.
func scalarSetBelow(dst *scalar, end uint64) {
	scalarSetUnknown(dst)
	dst.r64 = cnum64FromURange(0, end-1)
	scalarBoundsSync(dst)
}

// scalarAlignBounds: the ends of the ranges have the low bits that are known.
// False: there is no such number.
func scalarAlignBounds(s *scalar) bool {
	low := (s.varOff.Mask & -s.varOff.Mask) - 1
	up := (s.varOff.Value - s.r64.base) & low
	down := (s.r64.base + s.r64.size - s.varOff.Value) & low
	up32 := uint32((s.varOff.Value - uint64(s.r32.base)) & low)
	down32 := uint32((uint64(s.r32.base) + uint64(s.r32.size) - s.varOff.Value) & low)

	if up > s.r64.size || down > s.r64.size-up || up32 > s.r32.size || down32 > s.r32.size-up32 {
		return false
	}
	if up == 0 && down == 0 && up32 == 0 && down32 == 0 {
		return true
	}
	s.r64 = cnum64{s.r64.base + up, s.r64.size - up - down}
	s.r32 = cnum32{s.r32.base + up32, s.r32.size - up32 - down32}
	return scalarIntersect(s, s, 64)
}

// refineBounds: the number is in s and in bounds. Returns true if s got smaller.
func (eqs *bpfEquations) refineBounds(s *scalar, bounds *scalar) bool {
	if scalarSubsumes(bounds, s) {
		return false
	}
	n := *s
	if !scalarIntersect(&n, bounds, 64) || !scalarAlignBounds(&n) {
		eqs.infeasible = true
		return false
	}
	if scalarEqual(s, &n) {
		return false
	}
	*s = n
	eqs.normalized = false
	return true
}

// refineFromProduct: coef * (the number in s) is in bounds.
func (eqs *bpfEquations) refineFromProduct(s *scalar, coef int64, bounds *scalar) bool {
	step := abs64(coef)
	var n scalar

	if isPlusMinusOne(coef) {
		scalarScale(&n, bounds, coef)
		return eqs.refineBounds(s, &n)
	}
	// the products are on an arc of span + 1 numbers. [lo, hi] is bounds from its start
	span, o := mulOverflowU64(step, s.r64.size)
	if o || bounds.r64.size == math.MaxUint64 {
		if bits.OnesCount64(step) != 1 {
			return false
		}
		// a shift to the left: the bits that stay are known
		vo := bounds.varOff
		if coef < 0 {
			vo = ebpf.TnumNeg(vo)
		}
		sh := uint8(bits.Len64(step) - 1)
		b := ebpf.TnumRshift(vo, sh)
		scalarSetUnknown(&n)
		n.varOff = ebpf.Tnum{Value: b.Value, Mask: b.Mask | ^(math.MaxUint64 >> sh)}
		return eqs.refineBounds(s, &n)
	}
	sb := s.r64.base
	if coef < 0 {
		sb += s.r64.size
	}
	lo := bounds.r64.base - uint64(coef)*sb
	hi := lo + bounds.r64.size
	if hi < lo && lo <= span {
		return false
	}
	if hi < lo || lo == 0 {
		lo = 0
	} else {
		lo = (lo-1)/step + 1
	}
	hi = min(hi, span) / step
	if lo > hi {
		eqs.infeasible = true
		return false
	}
	scalarSetUnknown(&n)
	if coef > 0 {
		n.r64.base = s.r64.base + lo
	} else {
		n.r64.base = s.r64.base + (s.r64.size - hi)
	}
	n.r64.size = hi - lo
	return n.r64.size != math.MaxUint64 && eqs.refineBounds(s, &n)
}

// exprDivExact is bpf_expr_div_exact: x = (x - off) / coef. False if the result is
// not an expr.
func exprDivExact(x *expr, off uint64, coef int64) bool {
	var quot expr
	if coef == 0 {
		return false
	}
	if isPlusMinusOne(coef) {
		quot = makeExpr(x.coef*coef, x.vr, (x.off-off)*uint64(coef))
	} else {
		quot = makeExpr(x.coef/coef, x.vr, uint64(int64(x.off-off)/coef))
	}
	if quot.coef*coef != x.coef || quot.off*uint64(coef) != x.off-off {
		return false
	}
	*x = quot
	return true
}

// findNextDiff is bpf_find_next_diff: a - b as an expr. There can be more than
// one. False: no more. The search goes around the table once, from the
// equation that pos starts with.
func (e *env) findNextDiff(eqs *bpfEquations, a, b *expr, pos *equationPos, diff *expr) bool {
	seen := pos.seenCnt
	if a.coef == 0 || b.coef == 0 || a.vr == b.vr {
		v := b.vr
		if a.coef != 0 {
			v = a.vr
		}
		*diff = makeExpr(a.coef-b.coef, v, a.off-b.off)
		first := pos.seenCnt == 0
		pos.seenCnt++
		return first
	}
	if !varIsSym(a.vr) || !varIsSym(b.vr) || e.overLimitNow() {
		return false
	}
	for pos.seenCnt < uint32(len(eqs.symEqs)) {
		if pos.next >= uint32(len(eqs.symEqs)) {
			pos.next = 0
		}
		se := &eqs.symEqs[pos.next]
		pos.next++
		pos.seenCnt++
		i := findSymPos(se, varSymno(a.vr))
		j := 3
		if i < 3 {
			j = findSymPos(se, varSymno(b.vr))
		}
		if j == 3 || se.isOp() {
			continue
		}
		var factor expr
		var k int
		if isPlusMinusOne(se.coef[j]) {
			factor, k = makeExpr(0, 0, uint64(-b.coef)), j
		} else {
			factor, k = makeExpr(0, 0, uint64(a.coef)), i
		}
		if !exprDivExact(&factor, 0, se.coef[k]) ||
			factor.off*uint64(se.coef[i]) != uint64(a.coef) ||
			factor.off*uint64(se.coef[j]) != uint64(-b.coef) {
			continue
		}
		m := 3 - i - j
		*diff = symExpr(-int64(factor.off)*se.coef[m], se.sym[m],
			a.off-b.off-factor.off*se.off)
		e.addCost(uint64(pos.seenCnt-seen), costScan)
		return true
	}
	e.addCost(uint64(pos.seenCnt-seen), costScan)
	return false
}

// The table

// equationsBytes is the memory that a state is charged for its tables.
func equationsBytes(eqs *bpfEquations) uint64 {
	return uint64(len(eqs.xregEqs))*32 + uint64(len(eqs.symEqs))*64 + uint64(len(eqs.syms))*72
}

// copyEquations is bpf_equations_copy.
func copyEquations(dst, src *bpfEquations) {
	*dst = *src
	dst.xregEqs = append([]xregEquation(nil), src.xregEqs...)
	dst.symEqs = append([]symEquation(nil), src.symEqs...)
	dst.syms = append([]scalar(nil), src.syms...)
}

// newSym is bpf_new_sym. The result is varNone if there is no room.
func (e *env) newSym(eqs *bpfEquations, bounds *scalar) uint64 {
	cp := *bounds
	n := len(eqs.syms)
	for len(e.eq.scratch) < n+1 {
		e.eq.scratch = append(e.eq.scratch, symScratch{})
	}
	e.eq.scratch[n].refinedSweep = 0
	cp.grewOnce = false
	eqs.syms = append(eqs.syms, cp)
	eqs.normalized = false
	return varSym | uint64(n)
}

// isolateSym puts a sym with coef 1 or -1 on the left side. False if there is none,
// or it says nothing.
func isolateSym(se *symEquation) bool {
	lhs := -1
	for i := 0; i < 3; i++ {
		for j := i + 1; j < 3; j++ {
			if se.sym[j] != se.sym[i] {
				continue
			}
			se.coef[i] += se.coef[j]
			se.coef[j] = 0
		}
		if lhs < 0 && isPlusMinusOne(se.coef[i]) {
			lhs = i
		}
	}
	if lhs < 0 {
		return false
	}
	for i := lhs; i > 0; i-- {
		se.coef[i], se.coef[i-1] = se.coef[i-1], se.coef[i]
		se.sym[i], se.sym[i-1] = se.sym[i-1], se.sym[i]
	}
	if se.coef[1] == 0 {
		se.coef[1], se.coef[2] = se.coef[2], se.coef[1]
		se.sym[1], se.sym[2] = se.sym[2], se.sym[1]
	}
	sign := -se.coef[0]
	for i := 0; i < 3; i++ {
		se.coef[i] *= sign
		if se.coef[i] == 0 {
			se.sym[i] = noSym
		}
	}
	se.off *= uint64(sign)
	return se.coef[1] != 0
}

// forgetSymEquations deletes the equations that are marked, and the equations
// of insnIdx.
func (e *env) forgetSymEquations(eqs *bpfEquations, insnIdx int32) {
	e.addCost(uint64(len(eqs.symEqs)), costCopy)
	next := eqs.symEqs[:0]
	for _, se := range eqs.symEqs {
		if se.sym[0] == noSym || se.insnIdx == insnIdx {
			continue
		}
		next = append(next, se)
	}
	eqs.symEqs = next
}

// appendSymEquation: an insn deletes the equations of its earlier visit.
// normalizeEquations limits the table.
func (e *env) appendSymEquation(eqs *bpfEquations, se symEquation) bool {
	if se.insnIdx >= 0 && !e.eq.equationAdded {
		e.forgetSymEquations(eqs, se.insnIdx)
	}
	e.eq.equationAdded = true
	eqs.symEqs = append(eqs.symEqs, se)
	eqs.normalized = false
	return true
}

// addSymEquation is bpf_add_sym_equation.
func (e *env) addSymEquation(eqs *bpfEquations, se symEquation) bool {
	return isolateSym(&se) && e.appendSymEquation(eqs, se)
}

// addOp is bpf_add_op: res is what insn makes of op.
func (e *env) addOp(eqs *bpfEquations, insn int32, op *[2]expr, res *expr) bool {
	return res.coef == 1 && res.off == 0 && varIsSym(res.vr) &&
		res.vr != op[0].vr && res.vr != op[1].vr &&
		e.appendSymEquation(eqs, symEquation{
			coef:    [3]int64{1, op[0].coef, op[1].coef},
			sym:     [3]uint32{varSymno(res.vr), varSymno(op[0].vr), varSymno(op[1].vr)},
			insnIdx: insn, off: op[0].off, offSrc: op[1].off,
		})
}

// findOp is bpf_find_op: an insn like insn made res of op, or it makes a constant.
func (e *env) findOp(eqs *bpfEquations, insn int32, op *[2]expr, res *expr) bool {
	a := &e.raw[insn]
	var bounds, src scalar

	if op[0].coef == 0 && op[1].coef == 0 {
		scalarSetConst(&bounds, op[0].off)
		scalarSetConst(&src, op[1].off)
		scalarAlu(&bounds, &src, decodeInsn(a))
		*res = makeExpr(0, 0, bounds.varOff.Value)
		return bounds.varOff.IsConst()
	}
	if e.overLimitNow() {
		return false
	}
	e.addCost(uint64(len(eqs.symEqs)), costCopy)
	for i := range eqs.symEqs {
		se := &eqs.symEqs[i]
		if !se.isOp() || se.sym[0] == noSym {
			continue
		}
		b := &e.raw[se.insnIdx]
		x0, x1 := rhsExpr(se, 0), rhsExpr(se, 1)
		same := uint8(0xf7)
		if a.Code&0xf0 == ebpf.OpEND {
			same = 0xff
		}
		if (a.Code^b.Code)&same != 0 || a.Offset != b.Offset || x0 != op[0] || x1 != op[1] {
			continue
		}
		*res = symExpr(1, se.sym[0], 0)
		return true
	}
	return false
}

// xregEquationPos is xreg_equation_pos: the index of the equation of xreg, or of
// the first xreg after it.
func xregEquationPos(eqs *bpfEquations, xreg uint64) int {
	lo, hi := 0, len(eqs.xregEqs)
	for lo < hi {
		mid := (lo + hi) / 2
		if eqs.xregEqs[mid].xreg < xreg {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

// findXregEquation is bpf_find_xreg_equation.
func findXregEquation(eqs *bpfEquations, xreg uint64) *xregEquation {
	i := xregEquationPos(eqs, xreg)
	if i < len(eqs.xregEqs) && eqs.xregEqs[i].xreg == xreg {
		return &eqs.xregEqs[i]
	}
	return nil
}

// setXregEquation is bpf_set_xreg_equation: xreg holds x. It has no equation if
// x has no sym.
func (e *env) setXregEquation(eqs *bpfEquations, xreg uint64, x *expr, isPtr bool) {
	insert := x != nil && varIsSym(x.vr)
	i := xregEquationPos(eqs, xreg)
	found := i < len(eqs.xregEqs) && eqs.xregEqs[i].xreg == xreg
	if found && !insert {
		e.addCost(uint64(len(eqs.xregEqs)-i), costScan)
		eqs.xregEqs = append(eqs.xregEqs[:i], eqs.xregEqs[i+1:]...)
	} else if !found && insert {
		e.addCost(uint64(len(eqs.xregEqs)-i), costScan)
		eqs.xregEqs = append(eqs.xregEqs, xregEquation{})
		copy(eqs.xregEqs[i+1:], eqs.xregEqs[i:])
	}
	if insert {
		eqs.xregEqs[i] = xregEquation{xreg, x.coef, x.off, varSymno(x.vr), isPtr}
	}
	eqs.normalized = eqs.normalized && !found && !insert
}

// ptrOffIsTracked is ptr_off_is_tracked: the cpu can speculate past the jump that
// refines the offset.
func (e *env) ptrOffIsTracked(r *regState) bool {
	return e.bypassSpecV1 && regHasRange(r) && r.typ != ptrToInsn && r.typ&ptrUntrusted == 0
}

// findVarBounds is bpf_find_var_bounds: the bounds of v, and its register if it
// has one. nil if there are none.
func (e *env) findVarBounds(st *verifierState, v uint64) (s *scalar, reg *regState, isPtr bool) {
	fr, idx := uint32(v>>32), uint32(v)
	if varIsSym(v) {
		return &st.equations.syms[idx], nil, false
	}
	if fr > st.curframe || int(fr) >= len(st.frame) {
		return nil, nil, false
	}
	f := st.frame[fr]
	if idx >= xregTrip {
		if int(idx-xregTrip) < len(f.loopStack) {
			return &f.loopStack[idx-xregTrip].tripIndex, nil, false
		}
		return nil, nil, false
	}
	switch {
	case idx < ebpf.NumRegs:
		reg = &f.regs[idx]
	case !xregIsSlot(idx):
		return nil, nil, false
	default:
		spi := xregToSpi(idx)
		if spi >= len(f.stack) || f.stack[spi].slotType[regSize-1] != stackSpill {
			return nil, nil, false
		}
		reg = &f.stack[spi].spilled
	}
	if reg.typ == notInit {
		return nil, nil, false
	}
	isPtr = reg.typ != scalarValue
	if isPtr && !e.ptrOffIsTracked(reg) {
		return nil, reg, isPtr
	}
	return &reg.scalar, reg, isPtr
}

// regToXreg is bpf_reg_to_xreg: a hidden register has no value.
func regToXreg(st *verifierState, regno uint32) uint64 {
	if regno <= ebpf.RegFP {
		return makeXreg(st.curframe, regno)
	}
	return varNone
}

// equationXregBounds: a pointer that became a scalar is another number.
func (e *env) equationXregBounds(st *verifierState, xe *xregEquation) (*scalar, *regState) {
	s, reg, isPtr := e.findVarBounds(st, xe.xreg)
	if isPtr == xe.isPtr {
		return s, reg
	}
	return nil, nil
}

// xregExpr is bpf_xreg_expr: the value of xreg is a constant, the right side of its
// equation, or the xreg itself.
func (e *env) xregExpr(st *verifierState, xreg uint64, x *expr, isPtr *bool) bool {
	s, _, p := e.findVarBounds(st, xreg)
	*isPtr = p
	e.addCost(1, costXreg)
	if s == nil {
		return false
	}
	if s.varOff.IsConst() {
		*x = makeExpr(0, 0, s.varOff.Value)
		return true
	}
	xe := findXregEquation(&st.equations, xreg)
	if xe != nil && xe.isPtr == *isPtr {
		*x = symExpr(xe.coef, xe.sym, xe.off)
	} else {
		*x = makeExpr(1, xreg, 0)
	}
	return true
}

// evalExprNosync is eval_expr_nosync: it is not reduced.
func (e *env) evalExprNosync(st *verifierState, x *expr, bounds *scalar) {
	e.addCost(1, costXreg)
	if x.coef == 0 {
		scalarSetConst(bounds, x.off)
		return
	}
	var s *scalar
	if varIsSym(x.vr) {
		s = &st.equations.syms[varSymno(x.vr)]
	} else {
		s, _, _ = e.findVarBounds(st, x.vr)
	}
	scalarScale(bounds, s, x.coef)
	scalarAddConst(bounds, x.off)
}

// evalExpr is bpf_eval_expr.
func (e *env) evalExpr(st *verifierState, x *expr, bounds *scalar) {
	e.evalExprNosync(st, x, bounds)
	if x.coef == 0 || (x.coef == 1 && x.off == 0) || scalarIsUnknown(bounds) {
		return
	}
	e.addCost(4, costXreg)
	scalarBoundsSync(bounds)
}

// evalDiff is bpf_eval_diff.
func (e *env) evalDiff(st *verifierState, a, b *expr, bounds *scalar) {
	var bb scalar
	e.evalExprNosync(st, a, bounds)
	e.evalExprNosync(st, b, &bb)
	scalarAddScaled(bounds, bounds, &bb, -1)
	if !scalarIsUnknown(bounds) {
		scalarBoundsSync(bounds)
	}
}

// Jumps refine

// refinePtr: packet pointers that share an id move together, see
// find_good_pkt_pointers(). Do not reduce them one by one: the known bits cut
// one range and leave the other.
//
//	p = 20..40, bit 4 is set	q = p - 16 = 4..24, not 4..12
func (e *env) refinePtr(st *verifierState, ptr *regState, bounds *scalar) bool {
	s := &ptr.scalar
	n := *s
	old := s.r64

	// a constant offset has to fit in an int
	if !st.equations.refineBounds(&n, bounds) || n.r64.smin() <= -maxVarOff || n.r64.smax() >= maxVarOff {
		return false
	}
	if !typeIsPktPointer(ptr.typ) {
		*s = n
		return true
	}
	e.addCost(uint64(xregCount(st)), costScan)
	pt, pid := ptr.typ, ptr.id
	forEachReg(st, func(reg *regState) {
		if reg.typ != pt || reg.id != pid {
			return
		}
		smax := reg.r64.smax()
		var shift scalar
		scalarSetConst(&shift, reg.r64.base-old.base)
		known := reg.varOff
		scalarAdd(&reg.scalar, &shift, &n)
		known = ebpf.TnumIntersect(known, reg.varOff)
		if !ebpf.TnumSubregIsConst(known) {
			reg.varOff = known
		}
		trimPktRange(reg, smax)
	})
	return true
}

// markSymRefined: all states share the marks. If propagate_bounds() does not
// follow, clear the mark.
func (e *env) markSymRefined(sym, sweep uint32) {
	q := e.eq
	if q.scratch[sym].refinedSweep != 0 {
		return
	}
	q.scratch[sym].refinedSweep = sweep
	if sweep > 1 {
		q.scratch[q.refinedCnt].queuedSym = sym
		q.refinedCnt++
	}
}

// ensureScratch makes room for the syms of a state.
func (e *env) ensureScratch(n int) {
	for len(e.eq.scratch) < n {
		e.eq.scratch = append(e.eq.scratch, symScratch{})
	}
}

// refineSym: x is in bounds. If its sym got smaller, sweep has to look at the
// equations of the sym.
func (e *env) refineSym(eqs *bpfEquations, x expr, bounds scalar, sweep uint32) {
	scalarAddConst(&bounds, -x.off)
	if eqs.refineFromProduct(&eqs.syms[varSymno(x.vr)], x.coef, &bounds) {
		e.markSymRefined(varSymno(x.vr), sweep)
	}
}

// exprBoundsAfterJump is expr_bounds_after_jump: eval_expr_nosync(), and what
// the jump tells about a multiple of its operand.
func (e *env) exprBoundsAfterJump(st *verifierState, x *expr, bounds *scalar) {
	je := &e.eq.jumpExpr
	var tmp scalar

	e.evalExprNosync(st, x, bounds)
	if je.coef == 0 || x.coef == 0 || x.vr != je.vr {
		return
	}
	coef := x.coef / je.coef
	if coef*je.coef != x.coef {
		return
	}
	scalarScale(&tmp, &e.eq.jumpBounds, coef)
	scalarAddConst(&tmp, x.off-uint64(coef)*je.off)
	st.equations.refineBounds(bounds, &tmp)
}

func (e *env) symIsRefined(sym, sweep uint32) bool {
	return sym != noSym && (sweep == 0 || e.eq.scratch[sym].refinedSweep == sweep)
}

// runOp: what op makes of its operands. False: they have no number.
func (e *env) runOp(st *verifierState, op *symEquation, res *scalar) bool {
	x0, x1 := rhsExpr(op, 0), rhsExpr(op, 1)
	var src scalar

	e.addCost(1, costInsn)
	e.exprBoundsAfterJump(st, &x0, res)
	e.exprBoundsAfterJump(st, &x1, &src)
	if !scalarIntersect(res, res, 64) || !scalarIntersect(&src, &src, 64) {
		return false
	}
	scalarAlu(res, &src, decodeInsn(&e.raw[op.insnIdx]))
	return true
}

func (e *env) refineSymsByEquation(st *verifierState, se *symEquation, sweep uint32) {
	x := [2]expr{rhsExpr(se, 0), rhsExpr(se, 1)}
	eqs := &st.equations
	var operand [2]scalar
	var bounds scalar
	lhs := &eqs.syms[se.sym[0]]
	var refined [3]bool

	for i := 0; i < 3; i++ {
		refined[i] = e.symIsRefined(se.sym[i], sweep)
	}
	if (!refined[0] || se.isOp()) && !refined[1] && !refined[2] {
		return
	}
	if se.isOp() {
		if e.runOp(st, se, &bounds) && eqs.refineBounds(lhs, &bounds) {
			e.markSymRefined(se.sym[0], sweep+1)
		}
		return
	}
	e.addCost(1, costInsn)
	e.exprBoundsAfterJump(st, &x[0], &operand[0])
	e.exprBoundsAfterJump(st, &x[1], &operand[1])
	for i := 1; i >= 0; i-- {
		if x[i].coef == 0 || !(refined[0] || refined[2-i]) {
			continue
		}
		o := 1 - i
		scalarAddScaled(&bounds, lhs, &operand[o], -1)
		if !eqs.refineBounds(&operand[i], &bounds) {
			continue
		}
		refined[i+1] = true
		e.refineSym(eqs, x[i], operand[i], sweep+1)
	}
	scalarAddScaled(&bounds, &operand[0], &operand[1], 1)
	if operand[1].varOff.IsConst() {
		se.off += operand[1].varOff.Value
		se.coef[2] = 0
		se.sym[2] = noSym
	}
	if (refined[1] || refined[2]) && eqs.refineBounds(lhs, &bounds) {
		e.markSymRefined(se.sym[0], sweep+1)
	}
}

func (e *env) refineSymFromXreg(st *verifierState, xe *xregEquation) {
	x := symExpr(xe.coef, xe.sym, xe.off)
	s, _ := e.equationXregBounds(st, xe)
	var bounds scalar

	if s == nil {
		return
	}
	e.addCost(2, costXreg)
	e.evalExprNosync(st, &x, &bounds)
	if st.equations.refineBounds(&bounds, s) {
		e.refineSym(&st.equations, x, bounds, 1)
	}
}

// refineXreg: the number in the xreg of xe is in bounds.
func (e *env) refineXreg(st *verifierState, xe *xregEquation, bounds *scalar) {
	s, reg := e.equationXregBounds(st, xe)
	e.addCost(4, costXreg)
	if s == nil || e.overLimitNow() {
		return
	}
	if xe.isPtr {
		if !e.refinePtr(st, reg, bounds) {
			return
		}
	} else if !st.equations.refineBounds(s, bounds) {
		return
	}
	// (mark_reg_scratched only changes the log.)
}

// linkSymEquations links the equations that use a sym. A link is 3 * equation +
// position of the sym + 1.
func (e *env) linkSymEquations(eqs *bpfEquations) bool {
	q := e.eq
	i := 3 * len(eqs.symEqs)
	if len(q.useLinks) < i {
		q.useLinks = make([]uint32, 2*i)
	}
	e.addCost(uint64(len(eqs.symEqs)), costCopy)
	for sym := range eqs.syms {
		q.scratch[sym].firstUse = 0
	}
	for i > 0 {
		i--
		sym := eqs.symEqs[i/3].sym[i%3]
		if sym == noSym {
			continue
		}
		q.useLinks[i] = q.scratch[sym].firstUse
		q.scratch[sym].firstUse = uint32(i) + 1
	}
	return true
}

// propagateBounds: each sweep goes one equation further. A sym propagates
// once. all: to all xregs.
func (e *env) propagateBounds(st *verifierState, all bool) {
	q := e.eq
	eqs := &st.equations
	var bounds scalar

	e.ensureScratch(len(eqs.syms))
	e.addCost(uint64(len(eqs.syms)), costScan)
	q.refinedCnt = 0
	for i := range eqs.syms {
		if q.scratch[i].refinedSweep != 0 {
			q.scratch[q.refinedCnt].queuedSym = uint32(i)
			q.refinedCnt++
		}
	}
	if q.refinedCnt == 0 && !all {
		return
	}
	for i := uint32(0); i < q.refinedCnt && (i != 0 || e.linkSymEquations(eqs)) && !e.overLimitNow(); i++ {
		refined := &q.scratch[q.scratch[i].queuedSym]
		for link := refined.firstUse; link > 0; {
			link--
			se := &eqs.symEqs[link/3]
			// once in a sweep
			if (link%3 < 1 || !e.symIsRefined(se.sym[0], refined.refinedSweep)) &&
				(link%3 < 2 || !e.symIsRefined(se.sym[1], refined.refinedSweep)) {
				e.refineSymsByEquation(st, se, refined.refinedSweep)
			}
			link = q.useLinks[link]
		}
	}
	e.addCost(uint64(len(eqs.xregEqs)), costCopy)
	for i := range eqs.xregEqs {
		xe := &eqs.xregEqs[i]
		if !all && q.scratch[xe.sym].refinedSweep == 0 {
			continue
		}
		x := symExpr(xe.coef, xe.sym, xe.off)
		e.exprBoundsAfterJump(st, &x, &bounds)
		e.refineXreg(st, xe, &bounds)
	}
	for i := range eqs.syms {
		q.scratch[i].refinedSweep = 0
	}
}

func (e *env) refineFromReg(st *verifierState, regno uint32) {
	xe := findXregEquation(&st.equations, regToXreg(st, regno))
	reg := &st.frame[st.curframe].regs[regno]
	bounds := reg.scalar
	q := e.eq

	if reg.typ == scalarValue && scalarAlignBounds(&bounds) {
		reg.scalar = bounds
	} else if reg.typ != scalarValue && e.ptrOffIsTracked(reg) && !typeIsPktPointer(reg.typ) &&
		scalarAlignBounds(&bounds) {
		e.refinePtr(st, reg, &bounds)
	}
	if xe == nil {
		return
	}
	e.refineSymFromXreg(st, xe)
	if s, _ := e.equationXregBounds(st, xe); isPlusMinusOne(xe.coef) || xe.isPtr || s == nil {
		return
	}
	// the sym cannot show it if the product wraps
	x := symExpr(xe.coef, xe.sym, xe.off)
	e.evalExpr(st, &x, &bounds)
	if _, o := mulOverflowU64(abs64(x.coef), st.equations.syms[xe.sym].r64.size); scalarSubsumes(&reg.scalar, &bounds) && !o {
		return
	}
	q.jumpExpr = x
	q.jumpBounds = reg.scalar
	e.markSymRefined(xe.sym, 1)
	e.propagateBounds(st, false)
	q.jumpExpr.coef = 0
}

// equationsRefineByReg is bpf_equations_refine_by_reg: regno has fewer values now.
func (e *env) equationsRefineByReg(st *verifierState, regno uint32) {
	if e.eq == nil {
		return
	}
	e.ensureScratch(len(st.equations.syms))
	e.refineFromReg(st, regno)
	e.propagateBounds(st, false)
}

// equationsRefineAll is bpf_equations_refine_all: apply all equations.
func (e *env) equationsRefineAll(st *verifierState) {
	st.equations.needsRefine = false
	e.ensureScratch(len(st.equations.syms))
	e.addCost(uint64(len(st.equations.xregEqs)), costCopy)
	for i := range st.equations.xregEqs {
		e.refineSymFromXreg(st, &st.equations.xregEqs[i])
	}
	e.addCost(uint64(len(st.equations.symEqs)), costCopy)
	for i := range st.equations.symEqs {
		e.refineSymsByEquation(st, &st.equations.symEqs[i], 0)
	}
	e.propagateBounds(st, true)
}

func (e *env) symHasXreg(eqs *bpfEquations, sym uint32) bool {
	if e.overLimitNow() {
		return true
	}
	e.addCost(uint64(len(eqs.xregEqs)), costCopy)
	for i := range eqs.xregEqs {
		if eqs.xregEqs[i].sym == sym {
			return true
		}
	}
	return false
}

// skipTruncation: a truncation is a sum 'low bits = x - 2^n * high bits', see
// exprLowBits. Go back to x if only the low bits bits matter, and no xreg holds the
// low bits. all: also if an xreg does.
//
//	w2 = w1; w2 += -1; w2 &= 255;	the low 8 bits of r1 - 1
func (e *env) skipTruncation(eqs *bpfEquations, x *expr, bits uint32, all bool) {
	if e.overLimitNow() {
		return
	}
	e.addCost(uint64(len(eqs.symEqs)), costCopy)
	for i := len(eqs.symEqs) - 1; i >= 0; i-- {
		se := &eqs.symEqs[i]
		if varIsSym(x.vr) && se.sym[0] == varSymno(x.vr) && !se.isOp() &&
			uint64(x.coef*se.coef[2])&lowBits(bits) == 0 &&
			(all || !e.symHasXreg(eqs, se.sym[0])) {
			*x = exprScale(rhsExpr(se, 0), x.coef, x.off)
		}
	}
}

// refineDiff: "a - b op 0" holds.
func (e *env) refineDiff(st *verifierState, a, b *expr, op uint8, jmp32 bool) {
	var pos equationPos
	var bounds, zero scalar
	var diff expr

	for e.findNextDiff(&st.equations, a, b, &pos, &diff) {
		e.evalExpr(st, &diff, &bounds)
		scalarSetConst(&zero, 0)
		scalarsRefineCondOp(&bounds, &zero, op, jmp32)
		if !scalarIntersect(&bounds, &bounds, 64) {
			st.equations.infeasible = true
			return
		}
		if !varIsSym(diff.vr) {
			continue
		}
		e.refineSym(&st.equations, diff, bounds, 1)
		e.propagateBounds(st, false)
	}
}

// refineCarry: "x != low" holds. If low is (u32)x, then x is above U32_MAX.
func (e *env) refineCarry(st *verifierState, x, low expr, lowReg *regState) {
	untruncated := x
	var bounds scalar

	if lowReg.r64.umax() > math.MaxUint32 || !varIsSym(x.vr) {
		return
	}
	e.skipTruncation(&st.equations, &low, 32, true)
	e.skipTruncation(&st.equations, &untruncated, 32, true)
	if low.vr != untruncated.vr || uint32(low.coef-untruncated.coef) != 0 ||
		uint32(low.off-untruncated.off) != 0 {
		return
	}
	scalarSetUnknown(&bounds)
	bounds.r64 = cnum64FromURange(uint64(1)<<32, math.MaxUint64)
	e.refineSym(&st.equations, x, bounds, 1)
	e.propagateBounds(st, false)
}

// comparesNumbers: the jump compares two numbers, or the offsets of two
// pointers into one object.
func comparesNumbers(st *verifierState, in *ebpf.Insn) bool {
	dst := &st.frame[st.curframe].regs[in.Dst]
	src := &st.frame[st.curframe].regs[in.Src]
	if dst.typ == scalarValue {
		return src.typ == scalarValue
	}
	return in.Op&7 == ebpf.ClassJMP && sameMemoryOrigin(dst, src, in.Dst == in.Src)
}

// equationsJump is bpf_equations_jump: st went through the jump at idx, and its
// operands are refined. A jump that compares two numbers compares their
// difference with 0:
//
//	end = p + sym0; ... if (p != end)		sym0 != 0
func (e *env) equationsJump(st *verifierState, idx int, taken bool) {
	in := decodeInsn(&e.raw[idx])
	dst := &st.frame[st.curframe].regs[in.Dst]
	src := &st.frame[st.curframe].regs[in.Src]
	op := in.Op & 0xf0
	if !taken {
		op = bpfRevOpcode(op)
	}
	jmp32 := in.Op&7 == ebpf.ClassJMP32
	srcIsReg := in.Op&ebpf.SrcX != 0
	var isPtr bool
	maxv := int64(math.MaxInt64 / 2)
	if jmp32 {
		maxv = math.MaxInt32
	}
	minv := -maxv - 1
	var a, b expr

	if e.eq == nil {
		return
	}
	e.refineFromReg(st, uint32(in.Dst))
	if srcIsReg {
		e.refineFromReg(st, uint32(in.Src))
	}
	if len(st.equations.xregEqs) == 0 {
		return
	}
	e.propagateBounds(st, false)
	if !srcIsReg || in.Op&0xf0 == ebpf.OpJSET || !comparesNumbers(st, in) ||
		!e.xregExpr(st, regToXreg(st, uint32(in.Dst)), &a, &isPtr) ||
		!e.xregExpr(st, regToXreg(st, uint32(in.Src)), &b, &isPtr) {
		return
	}
	if op == ebpf.OpJEQ || op == ebpf.OpJNE {
		jmp32 = jmp32 || scalarsFitInBits(&dst.scalar, &src.scalar, 32)
	} else {
		// the difference does not wrap. An object is not in the first page.
		var lim cnum64
		switch {
		case isPtr:
			lim = cnum64FromSRange(-4096, maxVarOff)
		case op != bpfSignedOpcode(op):
			lim = cnum64FromSRange(0, int64(uint64(maxv)*2+1))
		default:
			lim = cnum64FromSRange(minv, maxv)
		}
		if !cnum64IsSubset(lim, dst.r64) || !cnum64IsSubset(lim, src.r64) {
			return
		}
		op = bpfSignedOpcode(op)
		jmp32 = false
	}
	e.refineDiff(st, &a, &b, op, jmp32)
	if op == ebpf.OpJNE && !jmp32 {
		e.refineCarry(st, a, b, src)
		e.refineCarry(st, b, a, dst)
	}
	if !jmp32 {
		return
	}
	// w1 += 1; if w1 != w2: the equation is for the number before the truncation
	u0, u1 := a, b
	e.skipTruncation(&st.equations, &u0, 32, true)
	e.skipTruncation(&st.equations, &u1, 32, true)
	if u0 != a {
		e.refineDiff(st, &u0, &b, op, true)
	}
	if u1 != b {
		e.refineDiff(st, &a, &u1, op, true)
	}
	if u0 != a && u1 != b {
		e.refineDiff(st, &u0, &u1, op, true)
	}
}

// equationsFork is bpf_equations_fork: the insn is checked in parts. In st the
// operand that it overwrites is in part. Without bypass_spec_v1 a join does not
// relate the constants again, see join_expr().
func (e *env) equationsFork(st *verifierState, part *scalar) {
	q := e.eq
	bounds := *part
	if q == nil || !e.bypassSpecV1 || !q.hasExpr[0] || q.operandExpr[0].coef == 0 {
		return
	}
	e.ensureScratch(len(st.equations.syms))
	scalarBoundsSync(&bounds)
	e.refineSym(&st.equations, q.operandExpr[0], bounds, 1)
	e.propagateBounds(st, false)
}

// equationsMaxSum is bpf_equations_max_sum: the largest sum of two arguments of
// a call: numbers, or offsets of pointers. Modulo 2^64.
func (e *env) equationsMaxSum(regno1, regno2 int) int64 {
	q := e.eq
	st := e.curState
	var pos equationPos
	var sum expr
	var bounds scalar
	m := int64(math.MaxInt64)

	if q == nil || regno1 < 0 || regno2 < 0 ||
		^uint32(q.hasArgExpr)&(1<<regno1|1<<regno2) != 0 {
		return m
	}
	neg := exprScale(q.argExpr[regno2], -1, 0)
	for e.findNextDiff(&st.equations, &q.argExpr[regno1], &neg, &pos, &sum) {
		e.evalExpr(st, &sum, &bounds)
		m = min(m, bounds.r64.smax())
	}
	return m
}

// Insns write

// equationsForgetXreg is bpf_equations_forget_xreg.
func (e *env) equationsForgetXreg(st *verifierState, xreg uint64) {
	e.setXregEquation(&st.equations, xreg, nil, false)
}

// copyXregEquation: to gets the number of from.
func (e *env) copyXregEquation(eqs *bpfEquations, to, from uint64) {
	xe := findXregEquation(eqs, from)
	if xe == nil {
		e.setXregEquation(eqs, to, nil, false)
		return
	}
	x := symExpr(xe.coef, xe.sym, xe.off)
	e.setXregEquation(eqs, to, &x, xe.isPtr)
}

// assignSym: the number in xreg is copied to another xreg. It needs a sym if
// it is liveAfter.
func (e *env) assignSym(xreg uint64, liveAfter bool, x *expr, isPtr *bool) bool {
	st := e.curState
	if !e.xregExpr(st, xreg, x, isPtr) {
		return false
	}
	if x.vr != xreg {
		return true
	}
	if !liveAfter {
		return false
	}
	s, _, p := e.findVarBounds(st, xreg)
	*isPtr = p
	x.vr = e.newSym(&st.equations, s)
	e.setXregEquation(&st.equations, xreg, x, *isPtr)
	return varIsSym(x.vr)
}

func (e *env) regIsLiveAfter(regno uint32) bool {
	return e.liveRegsBefore[e.insnIdx+1]&(1<<regno) != 0
}

// equationsSpill is bpf_equations_spill: register regno is spilled.
func (e *env) equationsSpill(frame *funcState, spi int, regno int) {
	st := e.curState
	slot := makeXreg(frame.frameno, spiToXreg(spi))
	var x expr
	var isPtr bool

	if e.eq != nil && regno >= 0 && !st.speculative &&
		e.assignSym(regToXreg(st, uint32(regno)), e.regIsLiveAfter(uint32(regno)), &x, &isPtr) {
		e.setXregEquation(&st.equations, slot, &x, isPtr)
	} else {
		e.equationsForgetXreg(st, slot)
	}
}

// equationsFill is bpf_equations_fill: the low size bytes of what is loaded are
// from the spilled register.
func (e *env) equationsFill(frame *funcState, spi int, size int) {
	if e.eq == nil {
		return
	}
	e.eq.fillXreg = makeXreg(frame.frameno, spiToXreg(spi))
	e.eq.fillBits = uint32(size * 8)
}

// equationsNextTrip is bpf_equations_next_trip: the state came back to the
// header of the loop at depth. A trip count or may_goto ends the loop long
// before the trip index gets to 2^63.
func (e *env) equationsNextTrip(st *verifierState, depth int) {
	ti := &st.curFunc().loopStack[depth].tripIndex
	scalarAddConst(ti, 1)
	ti.r64 = cnum64Intersect(ti.r64, cnum64FromURange(0, math.MaxInt64))
	scalarBoundsSync(ti)
	if e.eq == nil {
		return
	}
	xe := findXregEquation(&st.equations, makeXreg(st.curframe, xregTrip+uint32(depth)))
	if xe == nil {
		return
	}
	xe.off++
	e.ensureScratch(len(st.equations.syms))
	e.refineSymFromXreg(st, xe)
	e.propagateBounds(st, false)
	e.equationsClean(st)
}

// testsRest: rest is a constant minus a number, and not an iv that counts down.
// An equation has a cost, so wait until an unproven insn needs len.
func (e *env) testsRest(length, rest uint32) bool {
	st := e.curState
	xe := findXregEquation(&st.equations, regToXreg(st, rest))
	if xe == nil || xe.isPtr || xe.coef > 0 {
		return false
	}
	f := st.curFunc()
	for i := range f.loopStack {
		trip := findXregEquation(&st.equations, makeXreg(st.curframe, xregTrip+uint32(i)))
		if trip != nil && trip.sym == xe.sym {
			return false
		}
	}
	// e.pathSensitive is 4c's
	if e.xregInDataDeps(st, int(length)) {
		return true
	}
	e.imprecise = e.imprecise || e.err == nil
	return false
}

func insnIsCondJump(in *ebpf.Insn) bool {
	c := in.Op & 7
	op := in.Op & 0xf0
	return (c == ebpf.ClassJMP || c == ebpf.ClassJMP32) &&
		op != ebpf.OpJA && op != ebpf.OpCALL && op != ebpf.OpEXIT
}

// addDistanceEquation: the ranges of two numbers do not show how far they are
// from each other:
//
//	for (i = 0..3; i != n; i++)		for (p = t + 0..3; p != t + n; p++)
//	if (len > 64 - off) return; read(buf + off, len);
//
// Give the difference a sym. equationsJump refines it if it does not wrap. For an
// iv and its bound the first trip makes the equation. The other trips find it.
func (e *env) addDistanceEquation(in *ebpf.Insn) {
	st := e.curState
	top := st.curFunc().topLoop()
	var a, b, diff expr
	var bounds scalar
	var pos equationPos
	op := in.Op & 0xf0
	var isPtr bool
	isEq := op == ebpf.OpJEQ || op == ebpf.OpJNE

	if op == ebpf.OpJSET || !comparesNumbers(st, in) {
		return
	}
	if isEq && (top == nil || (top.peeled && top.trip != 0)) {
		return
	}
	if !isEq && !e.testsRest(uint32(in.Dst), uint32(in.Src)) && !e.testsRest(uint32(in.Src), uint32(in.Dst)) {
		return
	}
	e.equationsClean(st)
	if !e.assignSym(regToXreg(st, uint32(in.Dst)), true, &a, &isPtr) ||
		!e.assignSym(regToXreg(st, uint32(in.Src)), true, &b, &isPtr) ||
		e.findNextDiff(&st.equations, &a, &b, &pos, &diff) {
		return
	}
	e.evalDiff(st, &a, &b, &bounds)
	// len can get its bound from this jump
	if !isEq || !scalarIsUnknown(&bounds) {
		e.addSymEquation(&st.equations, symEquation{
			coef:    [3]int64{-1, a.coef, -b.coef},
			sym:     [3]uint32{varSymno(e.newSym(&st.equations, &bounds)), varSymno(a.vr), varSymno(b.vr)},
			insnIdx: int32(e.insnIdx), off: a.off - b.off,
		})
	}
}

// argsWithEquation is bpf_args_with_equation: at a call equationsBeforeInsn moves
// the equations of r1-r5 to the next frame.
func argsWithEquation(st *verifierState) uint16 {
	var args uint16
	for r := uint32(1); r <= 5; r++ {
		if findXregEquation(&st.equations, makeXreg(st.curframe+1, r)) != nil {
			args |= 1 << r
		}
	}
	return args
}

// equationsBeforeInsn is bpf_equations_before_insn: note the operands. Delete
// the equations of the registers that the insn writes.
func (e *env) equationsBeforeInsn() {
	in := decodeInsn(&e.raw[e.insnIdx])
	class, op := in.Op&7, in.Op&0xf0
	srcIsReg := in.Op&ebpf.SrcX != 0 && op != ebpf.OpEND
	alu := class == ebpf.ClassALU || class == ebpf.ClassALU64
	st := e.curState
	q := e.eq
	def := e.defRegs[e.insnIdx]
	fr := st.curframe
	eqs := &st.equations
	var isPtr bool

	if q == nil {
		return
	}
	e.ensureScratch(len(eqs.syms))
	if st.speculative || uint32(len(eqs.syms)) > 2*eqs.cleanSymCnt+ebpf.NumRegs-1 {
		e.equationsClean(st)
	}
	q.insnIdx = int32(e.insnIdx)
	q.fillXreg = varNone
	q.hasArgExpr = 0
	q.equationAdded, q.divided = false, false
	for i := 0; i < 2; i++ {
		r := uint32(in.Dst)
		if i != 0 {
			r = uint32(in.Src)
		}
		q.hasExpr[i], q.isPtr[i] = false, false
		if !alu || st.speculative {
			continue
		}
		if i != 0 && !srcIsReg {
			q.operandExpr[1] = makeExpr(0, 0, uint64(int64(in.Imm)))
			scalarSetConst(&q.operandBounds[1], uint64(int64(in.Imm)))
			q.hasExpr[1] = true
		} else if r <= ebpf.RegFP && st.regs()[r].typ != notInit {
			q.operandBounds[i] = st.regs()[r].scalar
			q.hasExpr[i] = e.assignSym(regToXreg(st, r), false, &q.operandExpr[i], &q.isPtr[i])
		}
	}
	if insnIsCondJump(in) && in.Op&ebpf.SrcX != 0 && !st.speculative &&
		in.Dst < ebpf.RegFP && in.Src < ebpf.RegFP {
		e.addDistanceEquation(in)
	}
	if class == ebpf.ClassJMP && op == ebpf.OpCALL {
		i := xregEquationPos(eqs, makeXreg(fr+1, 0))
		eqs.normalized = eqs.normalized && i == len(eqs.xregEqs)
		eqs.xregEqs = eqs.xregEqs[:i]
		for r := uint32(1); r <= 5 && i != 0; r++ {
			if e.xregExpr(st, makeXreg(fr, r), &q.argExpr[r], &isPtr) {
				q.hasArgExpr |= 1 << r
			}
		}
	}
	for r := uint32(0); r < ebpf.RegFP && uint32(def)>>r != 0 && len(eqs.xregEqs) != 0; r++ {
		if def&(1<<r) == 0 {
			continue
		}
		e.equationsForgetXreg(st, makeXreg(fr, r))
	}
}

// addDivmodEquation: x = divisor * quot + rem. Returns the expr of a new sym:
// quot or rem.
func (e *env) addDivmodEquation(x *expr, divisor uint64, quot, rem *scalar, wantQuot bool) bool {
	eqs := &e.curState.equations
	se := symEquation{
		coef:    [3]int64{-1, x.coef, -int64(divisor)},
		sym:     [3]uint32{0, varSymno(x.vr), 0},
		insnIdx: e.eq.insnIdx, off: x.off,
	}
	se.sym[0] = varSymno(e.newSym(eqs, rem))
	se.sym[2] = varSymno(e.newSym(eqs, quot))
	if wantQuot {
		*x = symExpr(1, se.sym[2], 0)
	} else {
		*x = symExpr(1, se.sym[0], 0)
	}
	e.eq.divided = true
	if !e.addSymEquation(eqs, se) {
		return false
	}
	e.refineSymsByEquation(e.curState, &eqs.symEqs[len(eqs.symEqs)-1], 0)
	for i := 0; i < 3; i++ {
		if se.coef[i] != 0 {
			e.eq.scratch[se.sym[i]].refinedSweep = 0
		}
	}
	return true
}

// rewriteExprByTruncation makes x an expr of the left side of se that has the
// same low bits bits.
func rewriteExprByTruncation(se *symEquation, x *expr, bits uint32) bool {
	factor := makeExpr(0, 0, uint64(x.coef))
	if se.sym[1] != varSymno(x.vr) || !exprDivExact(&factor, 0, se.coef[1]) ||
		factor.off*uint64(se.coef[2])&lowBits(bits) != 0 {
		return false
	}
	*x = symExpr(int64(factor.off), se.sym[0], x.off-factor.off*se.off)
	return true
}

func setOperand(op *symEquation, i int, x *expr) {
	op.coef[i+1] = x.coef
	op.sym[i+1] = uint32(x.vr)
	if i != 0 {
		op.offSrc = x.off
	} else {
		op.off = x.off
	}
}

// bitsRead: how many low bits of its operands does the insn of op read?
func (e *env) bitsRead(op *symEquation) uint32 {
	in := decodeInsn(&e.raw[op.insnIdx])
	bits := uint32(32)
	if in.Op&7 == ebpf.ClassALU64 {
		bits = 64
	}
	switch in.Op & 0xf0 {
	case ebpf.OpEND:
		return uint32(in.Imm)
	case ebpf.OpMOV:
		if in.Off != 0 {
			return uint32(in.Off)
		}
		return bits
	case ebpf.OpAND:
		if op.coef[2] == 0 {
			return min(uint32(binLen64(op.offSrc)), bits)
		}
	}
	return bits
}

func binLen64(x uint64) int { return bits.Len64(x) }

func (e *env) opSkipsTruncations(eqs *bpfEquations, op *symEquation) {
	nbits := e.bitsRead(op)
	for i := 0; i < 2 && nbits < 64; i++ {
		x := rhsExpr(op, i)
		if x.coef == 0 {
			continue
		}
		e.skipTruncation(eqs, &x, nbits, false)
		setOperand(op, i, &x)
	}
}

// readFromTruncation: a test of truncation tells more, if op reads no other bits:
//
//	r2 = r1; r2 &= 0xf8; r1 &= 0xff; if r1 > 8 goto out;
func (e *env) readFromTruncation(op *symEquation, truncation *symEquation) {
	for i := 0; i < 2 && op.isOp() && truncation.sym[0] != op.sym[0]; i++ {
		x := rhsExpr(op, i)
		if x.coef != 0 && rewriteExprByTruncation(truncation, &x, e.bitsRead(op)) {
			setOperand(op, i, &x)
		}
	}
}

// takeExprIfFits: res and candidate have the same low bits bits. If they are
// equal x gets candidate.
func (e *env) takeExprIfFits(res *scalar, x *expr, candidate expr, nbits uint32) bool {
	var bounds scalar
	e.evalExpr(e.curState, &candidate, &bounds)
	if !scalarsFitInBits(&bounds, res, nbits) {
		return false
	}
	*x = candidate
	return true
}

// exprLowBits: res is an extension of the low bits bits of x. Make x the value
// of res.
func (e *env) exprLowBits(res *scalar, x *expr, nbits uint32) bool {
	st := e.curState
	var bounds scalar

	if nbits == 64 {
		return true
	}
	if uint64(x.coef)&lowBits(nbits) != 0 {
		return false
	}
	if e.takeExprIfFits(res, x, *x, nbits) {
		return true
	}
	operand := *x
	e.skipTruncation(&st.equations, &operand, nbits, true)
	if e.takeExprIfFits(res, x, operand, nbits) {
		return true
	}
	e.skipTruncation(&st.equations, x, nbits, false)
	e.addCost(uint64(len(st.equations.symEqs)), costCopy)
	for i := 0; i < len(st.equations.symEqs); i++ {
		se := &st.equations.symEqs[i]
		if se.isOp() {
			continue
		}
		operand = *x
		if rewriteExprByTruncation(se, &operand, nbits) && e.takeExprIfFits(res, x, operand, nbits) {
			return true
		}
	}
	scalarSetUnknown(&bounds)
	if !e.addDivmodEquation(x, uint64(1)<<nbits, &bounds, res, false) {
		return false
	}
	// a number has a range for 32 bits
	if nbits < 32 {
		e.addCost(uint64(len(st.equations.symEqs)), costCopy)
		last := &st.equations.symEqs[len(st.equations.symEqs)-1]
		for i := range st.equations.symEqs {
			e.readFromTruncation(&st.equations.symEqs[i], last)
		}
	}
	return true
}

// assignSymToSrc: the source goes into the equation of the result.
func (e *env) assignSymToSrc() bool {
	q := e.eq
	in := decodeInsn(&e.raw[q.insnIdx])
	if !q.hasExpr[1] && in.Src != in.Dst && e.regIsLiveAfter(uint32(in.Src)) {
		q.hasExpr[1] = e.assignSym(regToXreg(e.curState, uint32(in.Src)), true, &q.operandExpr[1], &q.isPtr[1])
	}
	return q.hasExpr[1]
}

func (e *env) aluAdd(x *expr, sign int64, nbits uint32) bool {
	eqs := &e.curState.equations
	q := e.eq
	a, b := &q.operandExpr[0], &q.operandExpr[1]
	var bounds scalar
	var pos equationPos

	for i := 0; i < 2; i++ {
		if i != 0 && e.assignSymToSrc() || i == 0 && q.hasExpr[0] {
			continue
		}
		// it is dead after the insn. Its range is the sum minus the other operand.
		unb := q.operandBounds[i].r32.size == math.MaxUint32
		if nbits == 64 {
			unb = q.operandBounds[i].r64.size == math.MaxUint64
		}
		if unb || !(i != 0 || e.assignSymToSrc()) || q.operandExpr[1-i].coef == 0 {
			return false
		}
		q.operandExpr[i] = makeExpr(1, e.newSym(eqs, &q.operandBounds[i]), 0)
	}
	neg := exprScale(*b, -sign, 0)
	if e.findNextDiff(eqs, a, &neg, &pos, x) {
		return true
	}
	scalarAddScaled(&bounds, &q.operandBounds[0], &q.operandBounds[1], sign)
	scalarBoundsSync(&bounds)
	*x = makeExpr(1, e.newSym(eqs, &bounds), 0)
	return e.addSymEquation(eqs, symEquation{
		coef:    [3]int64{-1, a.coef, -neg.coef},
		sym:     [3]uint32{varSymno(x.vr), varSymno(a.vr), varSymno(b.vr)},
		insnIdx: q.insnIdx, off: a.off - neg.off,
	})
}

// aluLinear: an insn that is a sum, a product with a constant, or the reverse
// of that.
func (e *env) aluLinear(in *ebpf.Insn, res *scalar, x *expr) bool {
	nbits := uint32(32)
	if in.Op&7 == ebpf.ClassALU64 {
		nbits = 64
	}
	q := e.eq
	a := q.operandBounds[0].varOff
	b := q.operandBounds[1].varOff
	op := in.Op & 0xf0
	var bounds scalar

	if op == ebpf.OpMOV {
		if in.Imm != 0 || !e.assignSymToSrc() {
			return false
		}
		*x = q.operandExpr[1]
		n := uint32(in.Off)
		if in.Off == 0 {
			n = nbits
		}
		return e.exprLowBits(res, x, n)
	}
	if in.Off != 0 {
		return false
	}
	if (op == ebpf.OpOR || op == ebpf.OpXOR) && (a.Value|a.Mask)&(b.Value|b.Mask) == 0 {
		op = ebpf.OpADD
	}
	if op == ebpf.OpADD || op == ebpf.OpSUB {
		sign := int64(-1)
		if op == ebpf.OpADD {
			sign = 1
		}
		return e.aluAdd(x, sign, nbits) && e.exprLowBits(res, x, nbits)
	}
	if !q.hasExpr[0] {
		return false
	}
	if op == ebpf.OpMUL && q.operandExpr[0].coef == 0 && e.assignSymToSrc() {
		q.operandExpr[0], q.operandExpr[1] = q.operandExpr[1], q.operandExpr[0]
	}
	if !q.hasExpr[1] || q.operandExpr[1].coef != 0 {
		return false
	}
	*x = q.operandExpr[0]
	c := q.operandExpr[1].off & lowBits(nbits)
	scale := func() bool {
		cc := int64(c)
		if nbits == 32 {
			cc = int64(int32(c))
		}
		*x = exprScale(*x, cc, 0)
		return e.exprLowBits(res, x, nbits)
	}
	divide := func() bool {
		if c < 2 || (nbits == 32 && res64umax(&q.operandBounds[0]) > divLimit(op)) {
			return false
		}
		scalarSetBelow(&bounds, c)
		return e.addDivmodEquation(x, c, res, &bounds, true)
	}
	switch op {
	case ebpf.OpNEG:
		*x = exprScale(*x, -1, 0)
		return e.exprLowBits(res, x, nbits)
	case ebpf.OpLSH:
		if c >= uint64(nbits) {
			return false
		}
		c = uint64(1) << c
		return scale()
	case ebpf.OpMUL:
		return scale()
	case ebpf.OpAND:
		if c != 0 && c&(c+1) == 0 {
			return e.exprLowBits(res, x, min(uint32(bits.Len64(c)), nbits))
		}
		// x & -8 == x - (x & 7)
		scalarSetUnknown(&bounds)
		bounds.varOff = ebpf.TnumAnd(a, ebpf.TnumConst(^c))
		scalarBoundsSync(&bounds)
		return e.addDivmodEquation(x, 1, res, &bounds, true)
	case ebpf.OpRSH, ebpf.OpARSH:
		if c == 0 || c >= uint64(nbits) {
			return false
		}
		// w1 <<= 24; w1 s>>= 24;
		untruncated := *x
		if uint64(x.coef)&lowBits(uint32(c)) != 0 {
			e.skipTruncation(&e.curState.equations, &untruncated, nbits, true)
		}
		if (uint64(untruncated.coef)|untruncated.off)&lowBits(uint32(c)) == 0 {
			*x = makeExpr(untruncated.coef>>c, untruncated.vr, uint64(int64(untruncated.off)>>c))
			return e.exprLowBits(res, x, nbits-uint32(c))
		}
		c = uint64(1) << c
		return divide()
	case ebpf.OpDIV:
		return divide()
	}
	return false
}

func res64umax(s *scalar) uint64 { return s.r64.umax() }

func divLimit(op uint8) uint64 {
	if op == ebpf.OpARSH {
		return math.MaxInt32
	}
	return math.MaxUint32
}

// findSameOp: the operands of an op possibly skipped their truncations, see
// opSkipsTruncations.
func (e *env) findSameOp(x *expr) bool {
	eqs := &e.curState.equations
	q := e.eq
	se := symEquation{insnIdx: q.insnIdx}
	var op [2]expr

	if e.findOp(eqs, q.insnIdx, &q.operandExpr, x) {
		return true
	}
	for i := 0; i < 2; i++ {
		setOperand(&se, i, &q.operandExpr[i])
	}
	e.opSkipsTruncations(eqs, &se)
	for i := 0; i < 2; i++ {
		op[i] = rhsExpr(&se, i)
	}
	return e.findOp(eqs, q.insnIdx, &op, x)
}

// refineOpByTruncations is the same as readFromTruncation, the test is before op:
//
//	r2 = r1; r2 &= 0xff; if r2 > 0xdf goto out; r1 &= 0xf0;
func (e *env) refineOpByTruncations(op *symEquation) {
	eqs := &e.curState.equations
	var bounds scalar

	if e.bitsRead(op) >= 32 {
		return
	}
	e.addCost(uint64(len(eqs.symEqs)), costCopy)
	for i := range eqs.symEqs {
		se := &eqs.symEqs[i]
		if se.isOp() {
			continue
		}
		cp := *op
		e.readFromTruncation(&cp, se)
		if cp != *op && e.runOp(e.curState, &cp, &bounds) {
			eqs.refineBounds(&eqs.syms[op.sym[0]], &bounds)
		}
	}
}

// aluScalar: a sum does not tell all about the result. A jump that refines the
// operands runs the op again:
//
//	r2 = r1; r2 ^= 5; if r1 > 20 goto out;
func (e *env) aluScalar(in *ebpf.Insn, res *scalar, x *expr) bool {
	eqs := &e.curState.equations
	q := e.eq

	if in.Op&0xf0 == ebpf.OpMOV {
		q.operandExpr[0] = makeExpr(0, 0, 0)
		q.hasExpr[0] = in.Imm == 0
	}
	if q.hasExpr[0] && q.hasExpr[1] && e.findSameOp(x) {
		return true
	}
	ok := e.aluLinear(in, res, x)
	if (ok && !q.divided) || !q.hasExpr[0] || !e.assignSymToSrc() {
		return ok
	}
	if !ok {
		*x = makeExpr(1, e.newSym(eqs, res), 0)
	}
	if !e.addOp(eqs, q.insnIdx, &q.operandExpr, x) {
		return true
	}
	last := &eqs.symEqs[len(eqs.symEqs)-1]
	e.opSkipsTruncations(eqs, last)
	e.refineOpByTruncations(last)
	return true
}

// equationsAfterInsn is bpf_equations_after_insn: the insn is proven.
func (e *env) equationsAfterInsn() {
	st := e.curState
	q := e.eq
	var bounds scalar
	var x expr
	var ok, wasPtr bool

	if q == nil {
		return
	}
	in := decodeInsn(&e.raw[q.insnIdx])
	dst := regToXreg(st, uint32(in.Dst))
	class := in.Op & 7
	op := in.Op & 0xf0
	if (class != ebpf.ClassALU && class != ebpf.ClassALU64 && class != ebpf.ClassLDX) || st.speculative {
		return
	}
	e.ensureScratch(len(st.equations.syms))
	res, _, isPtr := e.findVarBounds(st, dst)
	if res == nil || res.varOff.IsConst() {
		return
	}
	bounds = *res
	if !isPtr && scalarAlignBounds(&bounds) {
		*res = bounds
	} else if !isPtr {
		st.equations.infeasible = true
	}
	switch {
	case class == ebpf.ClassLDX:
		ok = q.fillXreg != varNone &&
			e.assignSym(q.fillXreg, true, &x, &wasPtr) &&
			wasPtr == isPtr && e.exprLowBits(res, &x, q.fillBits)
	case op == ebpf.OpMOV && isPtr != q.isPtr[1]:
		ok = false
	case op != ebpf.OpMOV && b2i(isPtr) != b2i(q.isPtr[0])+b2i(q.isPtr[1]):
		ok = false
	case isPtr:
		ok = class == ebpf.ClassALU64 && e.aluLinear(in, res, &x)
	default:
		ok = e.aluScalar(in, res, &x)
	}
	if !ok || (x.coef != 0 && !varIsSym(x.vr)) {
		return
	}
	// it was computed before
	e.evalExprNosync(st, &x, &bounds)
	if !isPtr {
		st.equations.refineBounds(res, &bounds)
	}
	e.setXregEquation(&st.equations, dst, &x, isPtr)
}

// Clean up

func symHasOneUse(scratch []symScratch, sym uint32) bool {
	return sym != noSym && scratch[sym].useCnt == 1
}

func (e *env) countSymUses(eqs *bpfEquations) {
	scratch := e.eq.scratch
	e.ensureScratch(len(eqs.syms))
	scratch = e.eq.scratch
	e.addCost(uint64(len(eqs.syms)), costCopy)
	for i := range eqs.syms {
		scratch[i] = symScratch{}
	}
	e.addCost(uint64(len(eqs.xregEqs)), costCopy)
	for i := range eqs.xregEqs {
		if eqs.xregEqs[i].coef != 0 {
			scratch[eqs.xregEqs[i].sym].useCnt++
		}
	}
	e.addCost(uint64(len(eqs.symEqs)), costCopy)
	for i := range eqs.symEqs {
		se := &eqs.symEqs[i]
		for j := 0; j < 3; j++ {
			if se.coef[j] != 0 {
				scratch[se.sym[j]].useCnt++
			}
		}
		if se.isOp() {
			scratch[se.sym[0]].op = se
		}
	}
}

func replaceOperand(se *symEquation, sym uint32, newExpr *expr) {
	for i := 0; i < 2; i++ {
		if se.sym[i+1] != sym {
			continue
		}
		x := exprScale(*newExpr, se.coef[i+1], rhsExpr(se, i).off)
		setOperand(se, i, &x)
	}
	if se.sym[0] == sym || se.sym[0] == varSymno(newExpr.vr) {
		se.sym[0] = noSym
	}
}

// substituteSym replaces sym with x.
func (e *env) substituteSym(eqs *bpfEquations, sym uint32, x *expr, def *symEquation) bool {
	changed := false

	if e.overLimitNow() {
		return false
	}
	e.addCost(uint64(len(eqs.xregEqs)), costCopy)
	for i := range eqs.xregEqs {
		xe := &eqs.xregEqs[i]
		if xe.sym != sym {
			continue
		}
		xe.off += uint64(xe.coef) * x.off
		xe.coef *= x.coef
		xe.sym = varSymno(x.vr)
	}
	e.addCost(uint64(len(eqs.symEqs)), costCopy)
	for k := range eqs.symEqs {
		se := &eqs.symEqs[k]
		i := findSymPos(se, sym)
		if i == 3 || se == def || se.sym[0] == noSym {
			continue
		}
		if se.isOp() {
			replaceOperand(se, sym, x)
			continue
		}
		n := *se
		n.off += uint64(n.coef[i]) * x.off
		n.coef[i] *= x.coef
		n.sym[i] = varSymno(x.vr)
		if isolateSym(&n) {
			*se = n
		} else if i != 0 || x.coef == 0 || findSymPos(se, varSymno(x.vr)) < 3 {
			se.sym[0] = noSym
		}
		changed = true
	}
	return changed
}

// findOneUseSym: the position of the sym that only se uses. -1 if there is none.
func findOneUseSym(scratch []symScratch, se *symEquation) int {
	i := 2
	for i >= 0 && !symHasOneUse(scratch, se.sym[i]) {
		i--
	}
	return i
}

// refineSameSum: another equation is for the same sum as se. It gets the range
// of the sym at oneUse.
func (e *env) refineSameSum(eqs *bpfEquations, se *symEquation, oneUse int) bool {
	i := 0
	if oneUse == 0 {
		i = 1
	}
	j := 2
	if oneUse == 2 {
		j = 1
	}
	a := symExpr(se.coef[i], se.sym[i], se.off)
	b := symExpr(-se.coef[j], se.sym[j], 0)
	var pos equationPos
	var diff expr
	var bounds scalar

	// the other equation can be a wrong guess, and then both are lost
	if eqs == &e.eq.joinState.equations {
		return false
	}
	for b.coef != 0 && e.findNextDiff(eqs, &a, &b, &pos, &diff) {
		if !isPlusMinusOne(diff.coef) || varSymno(diff.vr) == noSym || varSymno(diff.vr) == se.sym[oneUse] {
			continue
		}
		scalarScale(&bounds, &eqs.syms[se.sym[oneUse]], -se.coef[oneUse])
		e.refineSym(eqs, diff, bounds, 1)
		eqs.symEqs[pos.next-1].insnIdx = -1
		return true
	}
	return false
}

// eliminateSym: no xreg holds the sym at pos of defEquation any more.
// Eliminate it from the equations:
//
//	p' = sym0 + len, sym0 = 8 * trip + sym1	->	p' = 8 * trip + sym2, sym2 is sym1 + len
func (e *env) eliminateSym(eqs *bpfEquations, defEquation *symEquation, pos int) bool {
	scratch := e.eq.scratch
	oneUse := findOneUseSym(scratch, defEquation)
	def := *defEquation
	var bounds scalar
	spare := def.insnIdx < 0

	if oneUse < 0 || oneUse == pos || !isPlusMinusOne(def.coef[pos]) {
		return false
	}
	defEquation.sym[0] = noSym
	rest := eqs.syms[def.sym[oneUse]]
	e.addCost(uint64(len(eqs.symEqs)), costCopy)
	for n := range eqs.symEqs {
		se := &eqs.symEqs[n]
		if se.isOp() {
			continue
		}
		i := findSymPos(se, def.sym[pos])
		if i == 3 || se == defEquation {
			continue
		}
		j := findOneUseSym(scratch, se)
		for k := 0; k < 3 && j < 0 && spare; k++ {
			if k != i && se.coef[k] != 0 && !scratch[se.sym[k]].determined {
				j = k
			}
		}
		if j < 0 {
			continue
		}
		e.addCost(4, costXreg)
		factor := -se.coef[i] * def.coef[pos]
		scalarScale(&bounds, &eqs.syms[se.sym[j]], se.coef[j])
		// no xreg gives the value of that sym. The sym of def takes its place.
		if !symHasOneUse(scratch, se.sym[j]) {
			se.sym[j] = def.sym[oneUse]
			spare = false
		}
		s := &eqs.syms[se.sym[j]]
		scalarAddScaled(s, &bounds, &rest, factor*def.coef[oneUse])
		scalarBoundsSync(s)
		se.coef[j] = 1
		se.coef[i] = factor * def.coef[3-pos-oneUse]
		se.sym[i] = def.sym[3-pos-oneUse]
		se.off += uint64(factor) * def.off
		se.insnIdx = -1
		// a sym with one use is the last choice for the left side
		se.coef[j], se.coef[2] = se.coef[2], se.coef[j]
		se.sym[j], se.sym[2] = se.sym[2], se.sym[j]
		oneUseSym := se.sym[2]
		if !isolateSym(se) || e.refineSameSum(eqs, se, findSymPos(se, oneUseSym)) {
			se.sym[0] = noSym
		}
	}
	return true
}

// onlyOpIsLeft: no xreg holds sym, no jump tested it. An op made it of the syms
// of sum: w1 += 1; w1 += 1;
func (e *env) onlyOpIsLeft(st *verifierState, sum *symEquation, sym uint32) bool {
	sc := &e.eq.scratch[sym]
	op := sc.op
	var bounds scalar

	return op != nil && sc.useCnt == 2 && (op.coef[1] == 0 || findSymPos(sum, op.sym[1]) < 3) &&
		(op.coef[2] == 0 || findSymPos(sum, op.sym[2]) < 3) &&
		e.runOp(st, op, &bounds) && scalarSubsumes(&st.equations.syms[sym], &bounds)
}

func (e *env) equationIsUseless(st *verifierState, se *symEquation) bool {
	scratch := e.eq.scratch
	symCnt, oneUseCnt := 0, 0

	if se.isOp() {
		return symHasOneUse(scratch, se.sym[0]) || (se.coef[1] == 0 && se.coef[2] == 0)
	}
	for i := 0; i < 3; i++ {
		if se.coef[i] != 0 && !e.onlyOpIsLeft(st, se, se.sym[i]) {
			symCnt++
		}
		if !symHasOneUse(scratch, se.sym[i]) {
			continue
		}
		oneUseCnt++
		if se.coef[i]&1 != 0 && scalarIsUnknown(&st.equations.syms[se.sym[i]]) {
			return true
		}
	}
	return oneUseCnt >= symCnt-1
}

func (e *env) forgetUselessEquations(st *verifierState) {
	eqs := &st.equations
	scratch := e.eq.scratch

	for more := true; more && !e.overLimitNow(); {
		more = false
		e.addCost(uint64(len(eqs.symEqs)), costCopy)
		for k := range eqs.symEqs {
			se := &eqs.symEqs[k]
			if se.sym[0] == noSym || !e.equationIsUseless(st, se) {
				continue
			}
			for i := 0; i < 3; i++ {
				if se.coef[i] != 0 {
					scratch[se.sym[i]].useCnt--
					if scratch[se.sym[i]].useCnt == 1 {
						more = true
					}
				}
			}
			se.sym[0] = noSym
		}
	}
	e.forgetSymEquations(eqs, math.MinInt32)
	next := eqs.xregEqs[:0]
	e.addCost(uint64(len(eqs.xregEqs)), costCopy)
	for _, xe := range eqs.xregEqs {
		if xe.coef != 0 && !symHasOneUse(scratch, xe.sym) {
			next = append(next, xe)
		} else if xe.coef != 0 {
			scratch[xe.sym].useCnt = 0
		}
	}
	eqs.xregEqs = next
}

// findUndeterminedSym: the sym that se determines. 3: all are determined. -1:
// more than one is not.
func findUndeterminedSym(scratch []symScratch, se *symEquation) int {
	pos := 3
	for i := 0; i < 3; i++ {
		if se.coef[i] == 0 || scratch[se.sym[i]].determined {
			continue
		}
		if pos < 3 || (i != 0 && se.isOp()) {
			return -1
		}
		pos = i
	}
	return pos
}

// leansOnOp: only an op tells a sym of se.
func leansOnOp(scratch []symScratch, se *symEquation) bool {
	for i := 0; i < 3; i++ {
		if se.coef[i] != 0 && scratch[se.sym[i]].byOp {
			return true
		}
	}
	return se.isOp()
}

// sumsPerXreg is SUMS_PER_XREG: for each xreg a state keeps twice that many sums
// and ops in total, see normalizeEquations.
const sumsPerXreg = 2

// normalizeEquations deletes what says nothing. It puts the rest in the order
// that checkEquations needs.
func (e *env) normalizeEquations(st *verifierState) {
	eqs := &st.equations
	substituted := false

	if eqs.normalized {
		return
	}
	e.ensureScratch(len(eqs.syms))
	scratch := e.eq.scratch
	for i := range eqs.syms {
		x := makeExpr(0, 0, eqs.syms[i].varOff.Value)
		if eqs.syms[i].varOff.IsConst() && e.substituteSym(eqs, uint32(i), &x, nil) {
			substituted = true
		}
	}
	// see readFromTruncation
	e.addCost(uint64(len(eqs.symEqs)), costCopy)
	for i := range eqs.symEqs {
		if se := &eqs.symEqs[i]; se.isOp() && e.bitsRead(se) < 32 {
			e.opSkipsTruncations(eqs, se)
		}
	}
again:
	for {
		if e.overLimitNow() {
			eqs.xregEqs, eqs.symEqs = eqs.xregEqs[:0], eqs.symEqs[:0]
		}
		e.forgetSymEquations(eqs, math.MinInt32)
		e.countSymUses(eqs)
		e.addCost(uint64(len(eqs.symEqs)), costCopy)
		for i := range eqs.symEqs {
			se := &eqs.symEqs[i]
			if se.isOp() || se.coef[2] != 0 || se.sym[0] == noSym {
				continue
			}
			e.refineSymsByEquation(st, se, 0)
			x := rhsExpr(se, 0)
			// sym0 = 2 * sym1, the only use of sym1: it shows only the low bits of sym0
			if !isPlusMinusOne(x.coef) && symHasOneUse(scratch, se.sym[1]) {
				continue
			}
			e.substituteSym(eqs, se.sym[0], &x, se)
			substituted = true
		}
		if substituted {
			e.forgetSymEquations(eqs, math.MinInt32)
			e.countSymUses(eqs)
			// two sums can be the same now. What an insn made keeps its form.
			for i := range eqs.symEqs {
				se := &eqs.symEqs[i]
				if se.isOp() {
					continue
				}
				pos := findOneUseSym(scratch, se)
				if pos >= 0 && se.insnIdx < 0 && e.refineSameSum(eqs, se, pos) {
					se.sym[0] = noSym
				}
			}
			e.forgetSymEquations(eqs, math.MinInt32)
			e.countSymUses(eqs)
			substituted = false
		}
		e.forgetUselessEquations(st)

		for i := range eqs.xregEqs {
			scratch[eqs.xregEqs[i].sym].determined = true
		}
		// The equations near the xregs go first. Cut a long chain: x += k; x += k; ...
		done := 0
		end := min(len(eqs.symEqs), 2*sumsPerXreg*len(eqs.xregEqs))
		var sweepStart int
		for {
			e.addCost(uint64(len(eqs.symEqs)-done), costCopy)
			sweepStart = done
			for k := done; k < len(eqs.symEqs) && done < end; k++ {
				se := &eqs.symEqs[k]
				pos := findUndeterminedSym(scratch, se)
				// sum += i & 1: go around the old sum, see eliminateSym
				if pos < 0 || (pos%3 != 0 && se.insnIdx >= 0 &&
					!symHasOneUse(scratch, se.sym[pos]) && leansOnOp(scratch, se)) {
					continue
				}
				if k != done {
					eqs.symEqs[k], eqs.symEqs[done] = eqs.symEqs[done], eqs.symEqs[k]
				}
				done++
			}
			for k := sweepStart; k < done; k++ {
				se := &eqs.symEqs[k]
				pos := findUndeterminedSym(scratch, se)
				if pos == 3 {
					continue
				}
				scratch[se.sym[pos]].byOp = leansOnOp(scratch, se)
				scratch[se.sym[pos]].determined = true
			}
			if !(sweepStart < done && done < end && !e.overLimitNow()) {
				break
			}
		}
		// Nothing refines the operands of the other ops. The other sums need a sym with one use.
		for k := done; k < len(eqs.symEqs); k++ {
			se := &eqs.symEqs[k]
			for i := 0; i < 3 && !se.isOp() && findOneUseSym(scratch, se) < 0; i++ {
				if se.coef[i] != 0 {
					scratch[se.sym[i]].newSymno = uint32(b2i(scratch[se.sym[i]].byOp))
				}
			}
		}
		cnt := 0
		e.addCost(uint64(len(eqs.symEqs)), costCopy)
		for k := range eqs.symEqs {
			se := &eqs.symEqs[k]
			if !se.isOp() || (k < done && scratch[se.sym[0]].newSymno == 0) {
				continue
			}
			se.sym[0] = noSym
			cnt++
		}
		if cnt != 0 {
			continue again
		}
		// the equations that are left lead through unknown syms. The last insn goes first.
		for c := 0; c < 2 && done < end; c++ {
			for k := len(eqs.symEqs) - 1; k >= done; k-- {
				se := &eqs.symEqs[k]
				for i := 0; i < 3 && (c != 0 || se.insnIdx >= 0); i++ {
					if se.coef[i] != 0 && !scratch[se.sym[i]].determined &&
						e.eliminateSym(eqs, se, i) {
						continue again
					}
				}
			}
		}
		if done != len(eqs.symEqs) {
			eqs.symEqs = eqs.symEqs[:done]
			continue again
		}
		break
	}

	eqs.normalized = true
	cnt := 0
	for i := range eqs.syms {
		scratch[i].refinedSweep = 0
		if scratch[i].useCnt == 0 {
			continue
		}
		if cnt != i {
			eqs.syms[cnt] = eqs.syms[i]
		}
		scratch[i].newSymno = uint32(cnt)
		cnt++
	}
	if cnt == len(eqs.syms) {
		return
	}
	eqs.syms = eqs.syms[:cnt]
	for i := range eqs.xregEqs {
		eqs.xregEqs[i].sym = scratch[eqs.xregEqs[i].sym].newSymno
	}
	for k := range eqs.symEqs {
		se := &eqs.symEqs[k]
		for i := 0; i < 3; i++ {
			if se.coef[i] != 0 {
				se.sym[i] = scratch[se.sym[i]].newSymno
			}
		}
	}
}

// equationsClean is bpf_equations_clean: dead xregs are cleared.
func (e *env) equationsClean(st *verifierState) {
	eqs := &st.equations

	if e.eq == nil {
		return
	}
	e.ensureScratch(len(eqs.syms))
	if st.speculative {
		eqs.xregEqs = eqs.xregEqs[:0]
	}
	e.addCost(uint64(len(eqs.xregEqs)), costCopy)
	next := make([]xregEquation, 0, len(eqs.xregEqs))
	for i := range eqs.xregEqs {
		xe := &eqs.xregEqs[i]
		if s, _ := e.equationXregBounds(st, xe); s != nil && !s.varOff.IsConst() {
			next = append(next, *xe)
			continue
		}
		e.refineSymFromXreg(st, xe)
		e.eq.scratch[xe.sym].refinedSweep = 0
	}
	eqs.normalized = eqs.normalized && len(next) == len(eqs.xregEqs)
	eqs.xregEqs = next
	if len(eqs.xregEqs) == 0 {
		eqs.symEqs, eqs.syms = eqs.symEqs[:0], eqs.syms[:0]
	}
	e.normalizeEquations(st)
	eqs.cleanSymCnt = uint32(len(eqs.syms))
}

// Subsume

// matchExpr translates x to the other state.
func (e *env) matchExpr(x *expr) bool {
	if x.coef == 0 {
		return true
	}
	sc := &e.eq.scratch[varSymno(x.vr)]
	*x = exprScale(sc.curExpr, x.coef, x.off)
	return sc.determined
}

// matchSym: sym of old is x in cur.
func (e *env) matchSym(old *bpfEquations, cur *verifierState, sym uint32, x *expr) bool {
	sc := &e.eq.scratch[sym]
	var bounds scalar
	var diff expr
	var pos equationPos

	for sc.determined && e.findNextDiff(&cur.equations, &sc.curExpr, x, &pos, &diff) {
		if diff.coef == 0 && diff.off == 0 {
			return true
		}
	}
	if sc.determined {
		return false
	}
	e.evalExpr(cur, x, &bounds)
	sc.determined = scalarSubsumes(&old.syms[sym], &bounds)
	sc.curExpr = *x
	return sc.determined
}

// checkSymEquation: hint is after the equation of cur that was found last. Most
// are in the same order.
func (e *env) checkSymEquation(old *bpfEquations, cur *verifierState, se *symEquation, hint *uint32) bool {
	scratch := e.eq.scratch
	pos := equationPos{next: *hint}
	var x [2]expr
	var diff expr
	var bounds scalar

	if se.isOp() {
		x[0], x[1] = rhsExpr(se, 0), rhsExpr(se, 1)
		return e.matchExpr(&x[0]) && e.matchExpr(&x[1]) &&
			e.findOp(&cur.equations, se.insnIdx, &x, &diff) &&
			e.matchSym(old, cur, se.sym[0], &diff)
	}
	// -coef[unmatched] * sym[unmatched] = x[0] - x[1]
	unmatched := 0
	for unmatched < 2 && scratch[se.sym[unmatched]].determined {
		unmatched++
	}
	for i := 0; i < 2; i++ {
		k := i
		if i >= unmatched {
			k++
		}
		sign, off := int64(1), se.off
		if i != 0 {
			sign, off = -1, 0
		}
		x[i] = symExpr(se.coef[k]*sign, se.sym[k], off)
		if !e.matchExpr(&x[i]) {
			return false
		}
	}
	for e.findNextDiff(&cur.equations, &x[0], &x[1], &pos, &diff) {
		var ok bool
		if se.coef[unmatched] == 0 {
			ok = diff.coef == 0 && diff.off == 0
		} else {
			ok = exprDivExact(&diff, 0, -se.coef[unmatched]) &&
				e.matchSym(old, cur, se.sym[unmatched], &diff)
		}
		if ok {
			*hint = pos.next
			return true
		}
	}
	// no other equation uses it
	if !symHasOneUse(scratch, se.sym[unmatched]) || !isPlusMinusOne(se.coef[unmatched]) {
		return false
	}
	e.evalDiff(cur, &x[b2i(se.coef[unmatched] <= 0)], &x[b2i(se.coef[unmatched] >= 0)], &bounds)
	return scalarSubsumes(&old.syms[se.sym[unmatched]], &bounds)
}

// checkEquations: are there values for the syms of old for which its
// equations hold in cur? forget: it is old. Mark the equations that do not
// hold, normalizeEquations deletes them.
func (e *env) checkEquations(old *bpfEquations, cur *verifierState, forget *bpfEquations) bool {
	var x expr
	var isPtr bool
	ok := true
	hint := uint32(0)

	e.countSymUses(old)
	e.addCost(uint64(len(old.xregEqs)), costCopy)
	for i := range old.xregEqs {
		xe := &old.xregEqs[i]
		if e.xregExpr(cur, xe.xreg, &x, &isPtr) && isPtr == xe.isPtr &&
			exprDivExact(&x, xe.off, xe.coef) && e.matchSym(old, cur, xe.sym, &x) {
			continue
		}
		if forget == nil {
			return false
		}
		xe.coef = 0
		forget.normalized, ok = false, false
	}
	e.addCost(uint64(len(old.symEqs)), costCopy)
	for i := range old.symEqs {
		se := &old.symEqs[i]
		// it depends on an equation that does not hold
		if !ok && findUndeterminedSym(e.eq.scratch, se) < 0 {
			continue
		}
		if e.checkSymEquation(old, cur, se, &hint) {
			continue
		}
		if forget == nil {
			return false
		}
		se.sym[0] = noSym
		forget.normalized, ok = false, false
	}
	return ok
}

// equationsSubsume is bpf_equations_subsume.
func (e *env) equationsSubsume(old, cur *verifierState) bool {
	// old ends after the next jump. The equations that showed it can be gone.
	if old.equations.infeasible && !cur.equations.infeasible && e.bypassSpecV1 {
		return false
	}
	// see loopStackSafe
	e.addCost(uint64(len(old.equations.xregEqs)), costCopy)
	for i := range old.equations.xregEqs {
		xe := &old.equations.xregEqs[i]
		if uint32(xe.xreg) < xregTrip {
			continue
		}
		s, _ := e.equationXregBounds(cur, xe)
		o, _ := e.equationXregBounds(old, xe)
		if s == nil || o == nil || !scalarSubsumes(o, s) {
			return false
		}
	}
	if len(old.equations.xregEqs) == 0 {
		return true
	}
	e.ensureScratch(len(old.equations.syms))
	return e.checkEquations(&old.equations, cur, nil)
}

// Join

// joinTripIndex is join_trip_index.
func (e *env) joinTripIndex(dst, src *verifierState, leftover *loop, widen bool) {
	for fr := uint32(0); fr <= dst.curframe; fr++ {
		d, s := dst.frame[fr].loopStack, src.frame[fr].loopStack
		for i := range d {
			en, sr := &d[i], &s[i]
			xreg := makeXreg(fr, xregTrip+uint32(i))
			old := en.tripIndex
			scalarUnion(&en.tripIndex, &sr.tripIndex)
			// An outer loop still has to find its thresholds.
			en.tripWidened = en.tripWidened || sr.tripWidened ||
				(widen && old.grewOnce && en.loop.header == dst.insnIdx)
			if en.loop == leftover {
				en.exitThreshold = sr.exitThreshold
			} else {
				en.exitThreshold = max(en.exitThreshold, sr.exitThreshold)
			}
			if leftover == nil || scalarEqual(&en.tripIndex, &old) {
				continue
			}
			var threshold uint64
			if widen {
				threshold = e.guessTripThreshold(dst, en, xreg)
			}
			en.tripIndex.grewOnce = true
			if threshold == 0 || threshold < en.tripIndex.r64.umax() {
				continue
			}
			en.tripWidened = true
			if threshold != math.MaxInt64 {
				en.loop.exitTrip = max(en.loop.exitTrip, threshold+1)
			}
			scalarSetUnknown(&old)
			old.r64 = cnum64FromURange(en.tripIndex.r64.umin(), threshold)
			scalarBoundsSync(&old)
			scalarUnion(&en.tripIndex, &old)
		}
	}
}

// equationsPreJoin is bpf_equations_pre_join: make the equations of dst hold for
// src too. Call it before the xregs are joined. leftover: the states are at its
// header. widen: src came around it.
func (e *env) equationsPreJoin(dst, src *verifierState, leftover *loop, widen bool) {
	top := src.frame[src.curframe].topLoop()
	enters := leftover != nil && top != nil && top.trip < dst.frame[dst.curframe].topLoop().trip

	if e.eq != nil {
		eqs := &e.eq.joinState.equations
		e.ensureScratch(max(len(dst.equations.syms), len(src.equations.syms)))
		// what enters the loop can break the equations that keep the xregs small
		if enters && dst.equations.needsRefine {
			e.equationsRefineAll(dst)
		}
		e.guessEquations(dst, src, leftover, widen)
		e.ensureScratch(len(eqs.syms))
		e.normalizeEquations(&e.eq.joinState)
		for !e.checkEquations(eqs, dst, eqs) || !e.checkEquations(eqs, src, eqs) {
			e.normalizeEquations(&e.eq.joinState)
		}
		if widen && !dst.speculative {
			e.noteLinearXregs(dst, eqs)
		}
		eqs.needsRefine = widen || dst.equations.needsRefine || src.equations.needsRefine
		dst.equations, *eqs = *eqs, dst.equations
	}
	e.joinTripIndex(dst, src, leftover, widen)
}

// equationsPostJoin is bpf_equations_post_join: the xregs of dst are joined.
// Some of them are gone.
func (e *env) equationsPostJoin(dst, src *verifierState) {
	cnt := len(dst.equations.xregEqs)
	if e.eq == nil {
		return
	}
	e.equationsClean(dst)
	for cnt != len(dst.equations.xregEqs) && !e.checkEquations(&dst.equations, src, &dst.equations) {
		e.normalizeEquations(dst)
	}
	dst.equations.infeasible = false
}
