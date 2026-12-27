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

// The equations of a join and the thresholds of a trip index:
// kernel/bpf/equation_join.c at Linux a79543c1.
//
// A phi is a sym of the join. It has one value in each state:
//
//	         trip   r1         r2             r3
//	old state   0      0          p              0..9
//	new state   1      4          p + 8          1..9
//	join        sym0   4 * sym0   p + 8 * sym0   sym1 = sym0 + sym2, sym2 is 0..9
//
// Not here (stage 4c): bpf_equations_hash and bpf_fast_forward_xregs, the
// path-sensitive run's.

import (
	"math"

	"gvisor.dev/gvisor/pkg/ebpf"
)

// joinPhi is struct join_phi: the values of a sym of the join in the two states.
type joinPhi struct {
	arg           [2]expr
	nextPhi       uint32 // see phiList
	inSymEquation bool
}

// noExpr: only the range is known.
var noExpr = expr{1, 0, varNone}

type ivThresholdKind uint8

const (
	thresholdExitJump ivThresholdKind = iota // of the trip index, by a jump that leaves the loop
	thresholdBodyJump                        // by another jump: the next trip can test its result
	thresholdSym                             // of a number that moves with it
	thresholdDiff                            // of the difference of two numbers
)

// ivThreshold is struct bpf_iv_threshold.
type ivThreshold struct {
	value int64
	kind  ivThresholdKind
	// the jump that gave it, and its index among the thresholds of that jump
	insnIdx, idx uint32
}

// equationJoin is struct equation_join.
type equationJoin struct {
	e            *env
	st           [2]*verifierState
	eqs          *bpfEquations
	leftoverLoop *loop
	widen        bool
	// the sym that is 0 in the old state and 1 in the new state
	selector uint64
	// by the sym of a state. 0: none, else the sym of the join + 1
	sym2phi  [2][]uint32
	phiLists []uint32
	hint     [3]uint32
	sums     uint32
}

func (j *equationJoin) phis() []joinPhi { return j.e.eq.phis }

func (j *equationJoin) phiArgs(v uint64) *[2]expr { return &j.e.eq.phis[varSymno(v)].arg }

func phiHasExprs(arg *[2]expr) bool { return arg[0] != noExpr && arg[1] != noExpr }

// phiList is phi_list: the index in phiLists of the list of phis that are made of
// the vars in arg. -1 if there can be only one.
func (j *equationJoin) phiList(arg *[2]expr) int {
	i := b2i(arg[0].coef == 0)
	if arg[i].coef == 0 {
		return 0
	}
	if !varIsSym(arg[i].vr) {
		return -1
	}
	return 1 + i*len(j.st[0].equations.syms) + int(varSymno(arg[i].vr))
}

// widenLow32: the low 32 bits go around their own circle to the next threshold:
//
//	int i = -5; do { ... } while (++i != 3);	i is 0xfffffffb..0xffffffff, 0..2
func (j *equationJoin) widenLow32(widened, joined, old *scalar, kind ivThresholdKind) {
	start := joined.r32.base
	end := start + joined.r32.size
	up := uint64(math.MaxUint32)
	if end == old.r32.base+old.r32.size {
		up = 0
	}
	down := uint64(math.MaxUint32)
	if start == old.r32.base {
		down = 0
	}
	if up == 0 && down == 0 {
		widened.varOff = ebpf.TnumWithSubreg(widened.varOff, joined.varOff)
	}
	for _, th := range j.leftoverLoop.forThresholds(j.e, kind) {
		up = min(up, uint64(uint32(th.value-int64(end))))
		down = min(down, uint64(uint32(int64(start)-th.value)))
	}
	if uint64(joined.r32.size)+up+down < math.MaxUint32 {
		widened.r32.intersectWith(cnum32{uint32(uint64(start) - down), uint32(uint64(joined.r32.size) + up + down)})
	}
}

// forThresholds is for_each_iv_threshold.
func (l *loop) forThresholds(e *env, kind ivThresholdKind) []*ivThreshold {
	e.addCost(uint64(len(l.ivThresholds)), costScan)
	var out []*ivThreshold
	for i := range l.ivThresholds {
		if l.ivThresholds[i].kind == kind {
			out = append(out, &l.ivThresholds[i])
		}
	}
	return out
}

func (j *equationJoin) newPhi(arg *[2]expr, bounds *[2]scalar, kind ivThresholdKind) uint64 {
	q := j.e.eq
	joined := bounds[0]
	var widened scalar
	mn, mx := int64(math.MinInt64), int64(math.MaxInt64)

	j.e.addCost(1, costInsn)
	scalarUnion(&joined, &bounds[1])
	grows := j.leftoverLoop != nil && !scalarEqual(&joined, &bounds[0])
	grewBefore := false
	if arg[0].vr != varNone {
		if s, _, _ := j.e.findVarBounds(j.st[0], arg[0].vr); s != nil {
			grewBefore = s.grewOnce
		}
	}
	if grows && j.widen && grewBefore {
		widened = joined
		for _, th := range j.leftoverLoop.forThresholds(j.e, kind) {
			if th.value >= joined.r64.smax() {
				mx = min(mx, th.value)
			}
			if th.value <= joined.r64.smin() {
				mn = max(mn, th.value)
			}
		}
		if kind == thresholdSym {
			scalarWiden(&widened, &bounds[0], mn, mx)
		} else {
			if joined.r64.smin() >= bounds[0].r64.smin() {
				mn = joined.r64.smin()
			}
			if joined.r64.smax() <= bounds[0].r64.smax() {
				mx = joined.r64.smax()
			}
			scalarSetUnknown(&widened)
			widened.r64 = cnum64Union(cnum64FromSRange(mn, mx), joined.r64)
		}
		j.widenLow32(&widened, &joined, &bounds[0], kind)
		// the step changes only to a divisor. A number that can wrap has no step.
		if widened.r64.smin() != math.MinInt64 && widened.r64.smax() != math.MaxInt64 {
			widened.step = joined.step
			widened.base = joined.base
		}
		joined = widened
	}
	n := len(j.eqs.syms)
	for len(q.phis) < n+1 {
		q.phis = append(q.phis, joinPhi{})
	}
	v := j.e.newSym(j.eqs, &joined)
	if !varIsSym(v) {
		return v
	}
	sn := varSymno(v)
	j.eqs.syms[sn].grewOnce = grewBefore || grows
	for i := 0; i < 2; i++ {
		q.phis[sn].arg[i] = arg[i]
		if arg[i].coef == 1 && varIsSym(arg[i].vr) && j.sym2phi[i][varSymno(arg[i].vr)] == 0 {
			j.sym2phi[i][varSymno(arg[i].vr)] = sn + 1
		}
	}
	q.phis[sn].nextPhi = 0
	q.phis[sn].inSymEquation = false
	var list *uint32
	if phiHasExprs(arg) {
		if li := j.phiList(arg); li >= 0 {
			list = &j.phiLists[li]
		}
	}
	for ; list != nil && *list != 0; list = &q.phis[*list-1].nextPhi {
		j.e.addCost(1, costScan)
	}
	if list != nil {
		*list = sn + 1
	}
	if arg[0].coef == 0 && arg[1].coef == 0 {
		j.selector = v
	}
	return v
}

// joinExpr: the expr that is x[0] in the old state and x[1] in the new state.
func (j *equationJoin) joinExpr(x *[2]expr, kind ivThresholdKind) expr {
	var arg [2]expr
	var res expr
	var bounds [2]scalar
	q := j.e.eq

	if x[0].coef == 0 && x[0] == x[1] {
		return x[0]
	}
	// the cpu can speculate past the test of one number that only goes with another one
	if (x[0].coef == 0 || x[1].coef == 0) && !j.e.bypassSpecV1 {
		return noExpr
	}
	var list *uint32
	if li := j.phiList(x); li >= 0 {
		list = &j.phiLists[li]
	}
	for list != nil && *list != 0 {
		symno := *list - 1
		next := &q.phis[symno].nextPhi
		phiArg := &q.phis[symno].arg
		j.e.addCost(1, costCopy)
		if phiArg[0].vr != x[0].vr || phiArg[1].vr != x[1].vr {
			list = next
			continue
		}
		j.e.addCost(1, costXreg)
		i := b2i(phiArg[0].coef == 0)
		if phiArg[i].coef != 0 {
			res = makeExpr(0, 0, uint64(x[i].coef))
		} else {
			res = makeExpr(0, 0, x[1].off-x[0].off)
		}
		if phiArg[i].coef != 0 && !exprDivExact(&res, 0, phiArg[i].coef) {
			list = next
			continue
		}
		res = makeExpr(int64(res.off), varSym|uint64(symno), x[0].off-res.off*phiArg[0].off)
		arg[0] = exprScale(phiArg[0], res.coef, res.off)
		arg[1] = exprScale(phiArg[1], res.coef, res.off)
		if arg[0] == x[0] && arg[1] == x[1] {
			return res
		}
		list = next
	}
	switch {
	case x[0].coef != 0:
		res.coef = x[0].coef
	case x[1].coef != 0:
		res.coef = x[1].coef
	default:
		res.coef = int64(x[1].off - x[0].off)
	}
	if x[0].coef != 0 || x[1].coef == 0 {
		res.off = x[0].off
	} else {
		res.off = x[1].off
	}
	arg[0], arg[1] = x[0], x[1]
	if !exprDivExact(&arg[0], res.off, res.coef) || !exprDivExact(&arg[1], res.off, res.coef) {
		res = makeExpr(1, varNone, 0)
		arg[0] = x[0]
	}
	j.e.evalExpr(j.st[0], &arg[0], &bounds[0])
	j.e.evalExpr(j.st[1], &arg[1], &bounds[1])
	res.vr = j.newPhi(&arg, &bounds, kind)
	return res
}

func (j *equationJoin) joinXreg(xreg uint64) {
	var x [2]expr
	var isPtr [2]bool

	if j.e.overLimitNow() || findXregEquation(j.eqs, xreg) != nil ||
		!j.e.xregExpr(j.st[0], xreg, &x[0], &isPtr[0]) ||
		!j.e.xregExpr(j.st[1], xreg, &x[1], &isPtr[1]) || isPtr[0] != isPtr[1] {
		return
	}
	kind := thresholdExitJump
	if uint32(xreg) < xregTrip {
		kind = thresholdSym
	}
	x[0] = j.joinExpr(&x, kind)
	j.e.setXregEquation(j.eqs, xreg, &x[0], isPtr[0])
}

func scalarsAreDisjoint(a, b *scalar) bool {
	return cnum64Intersect(a.r64, b.r64).isEmpty() || cnum32Intersect(a.r32, b.r32).isEmpty()
}

// joinOtherXregs: the xregs that have no equation. all: what a trip changes.
func (j *equationJoin) joinOtherXregs(all bool) {
	for fr := uint32(0); fr <= j.st[0].curframe; fr++ {
		cnt := spiToXreg(len(j.st[0].frame[fr].stack))
		j.e.addCost(uint64(cnt), costXreg)
		for xregno := uint32(0); xregno < cnt; xregno++ {
			a, _, _ := j.e.findVarBounds(j.st[0], makeXreg(fr, xregno))
			var b *scalar
			if a != nil {
				b, _, _ = j.e.findVarBounds(j.st[1], makeXreg(fr, xregno))
			}
			if b != nil && !scalarEqual(a, b) && (all || scalarsAreDisjoint(a, b)) {
				j.joinXreg(makeXreg(fr, xregno))
			}
		}
	}
}

// findDiff: most equations are in the same order in all tables.
func (j *equationJoin) findDiff(i int, a, b *expr, diff *expr) bool {
	pos := equationPos{next: j.hint[i]}
	eqs := j.eqs
	if i < 2 {
		eqs = &j.st[i].equations
	}
	if !j.e.findNextDiff(eqs, a, b, &pos, diff) {
		return false
	}
	j.hint[i] = pos.next
	return true
}

func (j *equationJoin) joinAddSymEquation(se symEquation) {
	for i := 0; i < 3; i++ {
		if se.coef[i] != 0 && se.sym[i] != noSym {
			j.e.eq.phis[se.sym[i]].inSymEquation = true
		}
	}
	j.sums += uint32(b2i(j.e.addSymEquation(j.eqs, se)))
}

// joinDiff: an equation for a - b. True if it needs no new sym. needsExpr: a range
// is not enough.
func (j *equationJoin) joinDiff(a, b expr, needsExpr bool) bool {
	phis := j.e.eq.phis
	symCnt := len(j.eqs.syms)
	var x [2]expr
	var xx, y, res expr
	var bounds [2]scalar

	if a.coef == 0 || b.coef == 0 || a.vr == b.vr || j.e.overLimitNow() {
		return true
	}
	if phis[varSymno(a.vr)].inSymEquation && phis[varSymno(b.vr)].inSymEquation &&
		j.findDiff(2, &a, &b, &res) {
		return true
	}
	if !phiHasExprs(j.phiArgs(a.vr)) || !phiHasExprs(j.phiArgs(b.vr)) {
		return false
	}
	for i := 0; i < 2; i++ {
		xx = exprScale(j.phiArgs(a.vr)[i], a.coef, 0)
		y = exprScale(j.phiArgs(b.vr)[i], b.coef, 0)
		if j.findDiff(i, &xx, &y, &x[i]) {
			continue
		}
		if needsExpr || !j.e.bypassSpecV1 || (i != 0 && x[0] == noExpr) {
			return false
		}
		j.e.evalDiff(j.st[i], &xx, &y, &bounds[i])
		x[i] = noExpr
	}
	i := b2i(x[0] == noExpr)
	if !phiHasExprs(&x) {
		j.e.evalExpr(j.st[i], &x[i], &bounds[i])
	}
	if phiHasExprs(&x) {
		res = j.joinExpr(&x, thresholdDiff)
	} else {
		res = makeExpr(1, j.newPhi(&x, &bounds, thresholdDiff), 0)
	}
	if res.coef != 0 && !varIsSym(res.vr) {
		return false
	}
	j.joinAddSymEquation(symEquation{
		coef:    [3]int64{a.coef, -b.coef, -res.coef},
		sym:     [3]uint32{varSymno(a.vr), varSymno(b.vr), varSymno(res.vr)},
		insnIdx: -1, off: -res.off,
	})
	return symCnt == len(j.eqs.syms)
}

// translateExpr: translate x from state input to the join.
func (j *equationJoin) translateExpr(input int, x *expr) bool {
	if x.coef == 0 {
		return true
	}
	symno := j.sym2phi[input][varSymno(x.vr)]
	if symno == 0 {
		return false
	}
	symno--
	*x = makeExpr(x.coef, varSym|uint64(symno), x.off-uint64(x.coef)*j.phiArgs(varSym | uint64(symno))[input].off)
	return true
}

func (j *equationJoin) joinOp(input int, se *symEquation) {
	var op, arg, res [2]expr

	for k := 0; k < 2; k++ {
		op[k] = rhsExpr(se, k)
		if !j.translateExpr(input, &op[k]) || (op[k].coef != 0 && !phiHasExprs(j.phiArgs(op[k].vr))) {
			return
		}
	}
	if j.e.findOp(j.eqs, se.insnIdx, &op, &res[0]) {
		return
	}
	for i := 0; i < 2; i++ {
		for k := 0; k < 2; k++ {
			if op[k].coef == 0 {
				arg[k] = op[k]
			} else {
				arg[k] = exprScale(j.phiArgs(op[k].vr)[i], op[k].coef, op[k].off)
			}
		}
		if !j.e.findOp(&j.st[i].equations, se.insnIdx, &arg, &res[i]) {
			return
		}
	}
	res[0] = j.joinExpr(&res, thresholdSym)
	j.e.addOp(j.eqs, se.insnIdx, &op, &res[0])
}

// joinSymEquations: the equations between the syms of state input.
func (j *equationJoin) joinSymEquations(input int) {
	eqs := &j.st[input].equations
	j.e.addCost(uint64(len(eqs.symEqs)), costCopy)
	for k := range eqs.symEqs {
		se := &eqs.symEqs[k]
		if se.isOp() {
			j.joinOp(input, se)
		}
		if se.isOp() || j.sums >= sumsPerXreg*uint32(len(j.eqs.xregEqs)) {
			continue
		}
		stop := 0
		if se.coef[2] == 0 {
			stop = 2
		}
		for last := 2; last >= stop; last-- {
			ai := b2i(last == 0)
			bi := 2
			if last == 2 {
				bi = 1
			}
			a := symExpr(se.coef[ai], se.sym[ai], 0)
			b := symExpr(-se.coef[bi], se.sym[bi], 0)
			if j.translateExpr(input, &a) && j.translateExpr(input, &b) && j.joinDiff(a, b, false) {
				break
			}
		}
	}
}

// joinKeepDiffs: two phis are one sym in state input: i, or i + 1. The first
// xregPhiCnt phis have xregs.
func (j *equationJoin) joinKeepDiffs(input int, xregPhiCnt uint32) {
	cnt := uint32(len(j.eqs.syms))
	for symno := uint32(1); symno < cnt && !j.e.overLimitNow(); symno++ {
		arg := j.phiArgs(varSym | uint64(symno))[input]
		var sym2phi *uint32
		if varIsSym(arg.vr) {
			sym2phi = &j.sym2phi[input][varSymno(arg.vr)]
		}
		firstSymno := symno
		if sym2phi != nil {
			firstSymno = *sym2phi - 1
		}
		if firstSymno >= symno {
			continue
		}
		j.joinDiff(symExpr(1, symno, 0), symExpr(arg.coef, firstSymno, 0), true)
		if arg.coef != 1 || symno >= xregPhiCnt {
			continue
		}
		// the equations of the sym can hold for this phi only
		*sym2phi = symno + 1
		j.joinSymEquations(input)
		*sym2phi = firstSymno + 1
	}
}

// findSumPart: find "x = *part + rest" in state input. *part is a constant in the
// other state.
func (j *equationJoin) findSumPart(input int, x uint64, part *expr) bool {
	eqs := &j.st[input].equations
	j.e.addCost(uint64(len(eqs.symEqs)), costCopy)
	for k := range eqs.symEqs {
		se := &eqs.symEqs[k]
		if se.isOp() {
			continue
		}
		pos := findSymPos(se, varSymno(x))
		for i := 0; i < 3 && pos < 3 && isPlusMinusOne(se.coef[pos]); i++ {
			if i == pos || se.coef[i] == 0 {
				continue
			}
			*part = symExpr(-se.coef[pos]*se.coef[i], se.sym[i], 0)
			if !j.translateExpr(input, part) || j.phiArgs(part.vr)[1-input].coef != 0 {
				continue
			}
			part.off = 0
			return true
		}
	}
	return false
}

// joinSumParts: a number grows with two trip indexes. Each state shows one of
// them:
//
//	old state  j = 0  x = 2 * k + d		join  m = 2 * k + 41 * j
//	new state  k = 0  x = 41 * j + d	      x = m + d
func (j *equationJoin) joinSumParts(phiCnt uint32) {
	var part [2]expr
	var sum expr
	for symno := uint32(0); symno < phiCnt && !j.e.overLimitNow(); symno++ {
		arg := *j.phiArgs(varSym | uint64(symno))
		if arg[0].coef != 1 || arg[1].coef != 1 || !varIsSym(arg[0].vr) || !varIsSym(arg[1].vr) ||
			!j.findSumPart(0, arg[0].vr, &part[0]) || !j.findSumPart(1, arg[1].vr, &part[1]) {
			continue
		}
		part[1].coef = -part[1].coef
		j.joinDiff(part[0], part[1], true)
		if j.findDiff(2, &part[0], &part[1], &sum) {
			j.joinDiff(symExpr(1, symno, 0), sum, true)
		}
	}
}

// joinBoundsBySelector: the ends of the range of v in the two states are on two
// lines. So a stored condition gives the range:
//
//	c = x == 0; ... if (c)
func (j *equationJoin) joinBoundsBySelector(v uint64, always bool) {
	arg := j.phiArgs(v)
	var a, b scalar

	if v == j.selector || !phiHasExprs(arg) {
		return
	}
	j.e.evalExpr(j.st[0], &arg[0], &a)
	j.e.evalExpr(j.st[1], &arg[1], &b)
	if !always && !scalarsAreDisjoint(&a, &b) {
		return
	}
	minSlope := int64(b.r64.base - a.r64.base)
	maxSlope := minSlope + int64(b.r64.size-a.r64.size)
	if max(a.r64.size, b.r64.size) >= math.MaxUint32 {
		if !always && max(a.r32.size, b.r32.size) == math.MaxUint32 {
			return
		}
		minSlope = int64(int32(b.r32.base - a.r32.base))
		maxSlope = int64(int32(minSlope + int64(b.r32.size) - int64(a.r32.size)))
	}
	if minSlope != 0 {
		j.joinDiff(makeExpr(1, v, 0), makeExpr(minSlope, j.selector, 0), false)
	}
	if maxSlope != 0 && maxSlope != minSlope {
		j.joinDiff(makeExpr(1, v, 0), makeExpr(maxSlope, j.selector, 0), false)
	}
}

// guessTripThreshold is bpf_guess_trip_threshold: where the trip index of en in
// dst can stop. 0: it is too early to know.
func (e *env) guessTripThreshold(dst *verifierState, en *loopStackEntry, xreg uint64) uint64 {
	value := uint64(math.MaxInt64)

	// without an equation nothing limits it
	if findXregEquation(&dst.equations, xreg) == nil {
		return value
	}
	if !en.tripIndex.grewOnce {
		return 0
	}
	if en.exitThreshold < value && en.exitThreshold >= en.tripIndex.r64.umax() {
		return en.exitThreshold
	}
	for kind := thresholdExitJump; kind <= thresholdBodyJump && value == math.MaxInt64; kind++ {
		for _, th := range en.loop.forThresholds(e, kind) {
			if uint64(th.value) >= en.tripIndex.r64.umax() {
				value = min(value, uint64(th.value))
			}
		}
	}
	return value
}

// guessEquations is bpf_guess_equations: guess the equations that hold for dst
// and src, see equationsPreJoin. The first join shows what a trip moves. The
// next walk finds the thresholds.
//
// It terminates. From the third join around a cycle, only the equations of dst
// are kept. An equation can only get weaker:
//
//	two xregs with one sym -> a sum with a new sym -> a wider sym -> no equation
//
// New equations come from constants, and a constant in dst gets a range only once.
func (e *env) guessEquations(dst, src *verifierState, leftover *loop, widen bool) {
	q := e.eq
	j := &equationJoin{e: e, st: [2]*verifierState{dst, src}, eqs: &q.joinState.equations,
		leftoverLoop: leftover, widen: widen, selector: varNone}
	top := dst.frame[dst.curframe].topLoop()

	j.eqs.xregEqs, j.eqs.symEqs, j.eqs.syms = j.eqs.xregEqs[:0], j.eqs.symEqs[:0], j.eqs.syms[:0]
	dn, sn := len(dst.equations.syms), len(src.equations.syms)
	j.sym2phi[0] = make([]uint32, dn)
	j.sym2phi[1] = make([]uint32, sn)
	j.phiLists = make([]uint32, dn+sn+2)
	q.equationAdded = true
	for fr := int(dst.curframe); fr >= 0; fr-- {
		for i := len(dst.frame[fr].loopStack) - 1; i >= 0; i-- {
			j.joinXreg(makeXreg(uint32(fr), xregTrip+uint32(i)))
		}
	}
	selectorIsTrip := j.selector != varNone
	for i := 0; i < 2; i++ {
		eqs := &j.st[i].equations
		e.addCost(uint64(len(eqs.xregEqs)), costCopy)
		for k := range eqs.xregEqs {
			j.joinXreg(eqs.xregEqs[k].xreg)
		}
	}
	j.joinOtherXregs(selectorIsTrip)
	bothInputs := !widen || selectorIsTrip || (top != nil && top.tripIndex.grewOnce && !top.tripWidened)
	symCnt := uint32(len(j.eqs.syms))
	for i := 0; i <= b2i(bothInputs); i++ {
		j.joinKeepDiffs(i, symCnt)
		j.joinSymEquations(i)
	}
	// the equations made phis too: i, and i before it was truncated to 32 bits
	if leftover != nil {
		j.joinKeepDiffs(0, 0)
	}
	if leftover != nil && !widen {
		j.joinSumParts(symCnt)
	}
	symCnt = uint32(len(j.eqs.syms))
	for i := uint32(0); j.selector != varNone && i < symCnt; i++ {
		j.joinBoundsBySelector(varSym|uint64(i), selectorIsTrip)
	}
}

// noteLinearXregs is bpf_note_linear_xregs: which xregs move with the trip index
// in dst? Some do not in the equations of the join:
//
//	i = (i + 1) & 63;
func (e *env) noteLinearXregs(dst *verifierState, join *bpfEquations) {
	f := dst.frame[dst.curframe]
	if len(f.loopStack) == 0 {
		return
	}
	tripXreg := makeXreg(dst.curframe, xregTrip+uint32(len(f.loopStack))-1)
	oldTrip := findXregEquation(&dst.equations, tripXreg)
	newTrip := findXregEquation(join, tripXreg)
	if oldTrip == nil || newTrip == nil {
		return
	}
	l := f.topLoop().loop
	e.addCost(uint64(len(dst.equations.xregEqs)), costCopy)
	for i := range dst.equations.xregEqs {
		xe := &dst.equations.xregEqs[i]
		if xe.sym != oldTrip.sym || uint32(xe.xreg>>32) != dst.curframe || uint32(xe.xreg) >= xregTrip {
			continue
		}
		nw := findXregEquation(join, xe.xreg)
		if nw == nil || nw.sym != newTrip.sym {
			l.nonlinearXregs.set(int(uint32(xe.xreg)))
		} else if !l.linearXregs.has(int(uint32(xe.xreg))) {
			l.linearXregs.set(int(uint32(xe.xreg)))
			e.newLinearXreg = true
		}
	}
}

// equationsJoinForgets is bpf_equations_join_forgets: an xreg of dataDeps and an
// xreg of xregs in frame fr have one sym in a and not in b.
func (e *env) equationsJoinForgets(a, b *verifierState, fr uint32, dataDeps, xregs *xmask, nbits int) bool {
	var x expr
	var isPtr bool
	e.ensureScratch(len(a.equations.syms))
	e.addCost(uint64(len(a.equations.xregEqs)), costCopy)
	for i := range a.equations.xregEqs {
		e.eq.scratch[a.equations.xregEqs[i].sym] = symScratch{}
	}
	e.addCost(uint64(len(a.equations.xregEqs)), costCopy)
	for i := range a.equations.xregEqs {
		xe := &a.equations.xregEqs[i]
		if uint32(xe.xreg>>32) != fr || int(uint32(xe.xreg)) >= nbits || !xregs.has(int(uint32(xe.xreg))) {
			continue
		}
		sym := &e.eq.scratch[xe.sym]
		if e.xregExpr(b, xe.xreg, &x, &isPtr) {
			sym.forgotten = sym.forgotten || (sym.determined && x.vr != sym.curExpr.vr)
			sym.determined = true
			sym.curExpr = x
		}
		sym.inDataDeps = sym.inDataDeps || dataDeps.has(int(uint32(xe.xreg)))
		if sym.forgotten && sym.inDataDeps {
			return true
		}
	}
	return false
}

// Thresholds

// addIvThreshold is add_iv_threshold: a jump gives thresholds in many states.
// Keep the last one in the direction of step. No step: value is for the syms
// of the current state only.
func (e *env) addIvThreshold(l *loop, value, step int64, kind ivThresholdKind, idx uint32) {
	var th *ivThreshold
	for _, t := range l.forThresholds(e, kind) {
		if t.insnIdx == uint32(e.insnIdx) && t.idx == idx {
			th = t
			break
		}
	}
	if th != nil {
		if value == th.value || (step != 0 && (step > 0) == (value < th.value)) {
			return
		}
		th.value = value
	} else {
		l.ivThresholds = append(l.ivThresholds, ivThreshold{value, kind, uint32(e.insnIdx), idx})
	}
	if e.log.level&logLevel2 != 0 {
		what := "a number"
		if kind <= thresholdBodyJump {
			what = "the trip index"
		}
		e.log.printf("loop at %d: %s has threshold %d\n", l.header, what, value)
	}
}

// matchIv writes x as a function of tripVar. It starts from the far end of what
// is added.
func (e *env) matchIv(st *verifierState, x *expr, tripVar uint64, low32, startIsRange *bool) bool {
	var bounds scalar

	for n := 0; x.coef != 0 && x.vr != tripVar && n < len(st.equations.symEqs); n++ {
		if !varIsSym(x.vr) || e.overLimitNow() {
			return false
		}
		var ext *symEquation
		e.addCost(uint64(len(st.equations.symEqs)), costCopy)
		for k := range st.equations.symEqs {
			se := &st.equations.symEqs[k]
			if se.isOp() {
				continue
			}
			i := findSymPos(se, varSymno(x.vr))
			if i == 3 {
				continue
			}
			kk := findSymPos(se, varSymno(tripVar))
			if i == 0 && uint8(se.coef[2]) == 0 {
				ext = se
			}
			if kk == 3 || !isPlusMinusOne(se.coef[i]) {
				continue
			}
			m := 3 - i - kk
			rest := symExpr(-x.coef*se.coef[i]*se.coef[m], se.sym[m],
				x.off-uint64(x.coef*se.coef[i])*se.off)
			e.evalExpr(st, &rest, &bounds)
			*x = makeExpr(-x.coef*se.coef[i]*se.coef[kk], tripVar, bounds.r64.base)
			if bounds.r64.size > math.MaxUint32 && bounds.r32.size == math.MaxUint32 {
				return false
			}
			*startIsRange = bounds.r64.size != 0
			*low32 = *low32 || bounds.r64.size >= math.MaxUint32
			if *low32 {
				x.off = uint64(bounds.r32.base)
				if x.coef < 0 {
					x.off += uint64(bounds.r32.size)
				}
			} else if x.coef < 0 {
				x.off += bounds.r64.size
			}
			return x.coef != 0
		}
		if ext == nil {
			return false
		}
		*x = exprScale(rhsExpr(ext, 0), x.coef, x.off)
	}
	return x.coef != 0 && x.vr == tripVar
}

func extendLow32(x uint64, sext bool) uint64 {
	if sext {
		return uint64(int64(int32(x)))
	}
	return uint64(uint32(x))
}

// computeTripCount: "*x op bound" holds in the trips that continue. In how many,
// if each adds step to it? *x becomes the end of the range in which they
// continue.
func computeTripCount(step int64, x *uint64, op uint8, jmp32 bool, bound scalar) uint64 {
	var bodyRange scalar
	var arc cnum64

	if op == ebpf.OpJNE && jmp32 {
		s := uint32(0)
		if step > 0 {
			s = bound.r32.size
		}
		scalarSetConst(&bound, uint64(bound.r32.base+s))
	} else if op == ebpf.OpJNE {
		s := uint64(0)
		if step > 0 {
			s = bound.r64.size
		}
		scalarSetConst(&bound, bound.r64.base+s)
	}
	scalarSetUnknown(&bodyRange)
	scalarsRefineCondOp(&bodyRange, &bound, op, jmp32)
	if jmp32 {
		arc = cnum64{uint64(bodyRange.r32.base), uint64(bodyRange.r32.size)}
	} else {
		arc = bodyRange.r64
	}
	left := *x - arc.base
	if jmp32 {
		left = uint64(uint32(left))
	}
	if left > arc.size {
		return 0
	}
	*x = arc.base
	if step > 0 {
		*x += arc.size
	}
	switch {
	case !jmp32:
	case op == bpfSignedOpcode(op) && op != ebpf.OpJNE:
		*x = uint64(int64(int32(*x)))
	default:
		*x = uint64(uint32(*x))
	}
	n := left
	if step > 0 {
		n = arc.size - left
	}
	return min(n/abs64(step), math.MaxUint64-1) + 1
}

// loopCondOpcode: the jump stays in the loop if operand 0 or 1, or their
// difference, is "op" the bound.
func loopCondOpcode(in *ebpf.Insn, taken bool, i int) uint8 {
	op := in.Op & 0xf0
	if !taken {
		op = bpfRevOpcode(op)
	}
	switch i {
	case 0:
		return op
	case 1:
		return bpfFlipOpcode(op)
	}
	return bpfSignedOpcode(op)
}

// clampDiffStart: the difference starts from x, but not further out than
// bound[1] - bound[0] can be.
func clampDiffStart(bound *[3]scalar, x, step int64) int64 {
	a, b := bound[1].r64.smin(), bound[0].r64.smax()
	if step < 0 {
		a, b = bound[1].r64.smax(), bound[0].r64.smin()
	}
	d, o := subOverflowS64(a, b)
	if o {
		return x
	}
	if step < 0 {
		return min(x, d)
	}
	return max(x, d)
}

// insnIsInLoop is insn_is_in_loop.
func (e *env) insnIsInLoop(l *loop, idx int) bool {
	if idx < 0 || idx >= len(e.raw) {
		return false
	}
	h := e.loopAtIndex(idx)
	return h == l.header || e.isNestedLoop(h, l.header)
}

// collectIvThresholds is bpf_collect_iv_thresholds: the jump at insnIdx tests a
// number that moves with the trip index. Find thresholds.
func (e *env) collectIvThresholds() {
	in := decodeInsn(&e.raw[e.insnIdx])
	st := e.curState
	f := st.curFunc()
	top := f.topLoop()
	var isIv, low32, startIsRange [3]bool
	var staysInLoop [2]bool
	var x [3]expr
	var bound [3]scalar
	var pos equationPos
	var isPtr bool
	tripCarry := false

	if e.eq == nil || top == nil {
		return
	}
	if e.thresholdsEpoch == nil {
		e.thresholdsEpoch = make([]uint32, len(e.raw))
		e.ivOperand = make([]uint8, len(e.raw))
	}
	if e.pathSensitive {
		if e.ivOperand[e.insnIdx] == 0 {
			return
		}
	} else if len(st.equations.xregEqs) == 0 ||
		(top.tripWidened && e.thresholdsEpoch[e.insnIdx] == top.loop.leftoverEpoch) {
		return
	}
	x[1] = makeExpr(0, 0, uint64(int64(in.Imm)))
	if !e.xregExpr(st, regToXreg(st, uint32(in.Dst)), &x[0], &isPtr) ||
		(in.Op&ebpf.SrcX != 0 && !e.xregExpr(st, regToXreg(st, uint32(in.Src)), &x[1], &isPtr)) {
		return
	}
	e.evalExpr(st, &x[1], &bound[0])
	e.evalExpr(st, &x[0], &bound[1])
	scalarSetConst(&bound[2], 0)
	staysInLoop[0] = e.insnIsInLoop(top.loop, e.insnIdx+1)
	staysInLoop[1] = e.insnIsInLoop(top.loop, e.insnIdx+int(in.Off)+1)
	isBodyJump := staysInLoop[0] && staysInLoop[1]
	for i := range low32 {
		low32[i] = in.Op&7 == ebpf.ClassJMP32
	}
	if e.pathSensitive {
		if isBodyJump {
			for range top.loop.forThresholds(e, thresholdExitJump) {
				return
			}
		}
		i := int(e.ivOperand[e.insnIdx]) - 1
		e.noteTripsLeft(top, &bound[1-i], loopCondOpcode(in, staysInLoop[1], i),
			low32[i], &bound[i], isBodyJump)
		return
	}
	var trip expr
	tx := makeXreg(st.curframe, xregTrip+uint32(len(f.loopStack))-1)
	if !e.xregExpr(st, tx, &trip, &isPtr) || !varIsSym(trip.vr) {
		return
	}
	if x[0].coef != 0 && x[1].coef != 0 && e.findNextDiff(&st.equations, &x[0], &x[1], &pos, &x[2]) {
		// it gets to 0
		e.addIvThreshold(top.loop, int64(x[0].off-x[1].off), 0, thresholdDiff, 0)
		e.addIvThreshold(top.loop, int64(x[1].off-x[0].off), 0, thresholdDiff, 1)
		e.addIvThreshold(top.loop, -x[2].coef*int64(x[2].off), 0, thresholdDiff, 2)
	} else {
		x[2].coef = 0
	}
	for i := 0; i < 3; i++ {
		isIv[i] = e.matchIv(st, &x[i], trip.vr, &low32[i], &startIsRange[i])
		// the step in one trip
		step := makeExpr(0, 0, uint64(x[i].coef))
		isIv[i] = isIv[i] && exprDivExact(&step, 0, trip.coef)
		x[i].coef = int64(step.off)
	}
	// they do not get closer
	if isIv[0] && isIv[1] && !startIsRange[0] && !startIsRange[1] && x[0].coef == x[1].coef {
		// but 'x != (u32)x' is 'x > U32_MAX', see refineCarry(). Operand i is x.
		i := b2i(bound[1].r64.umax() <= math.MaxUint32)
		if (in.Op != ebpf.ClassJMP|ebpf.OpJNE|ebpf.SrcX && in.Op != ebpf.ClassJMP|ebpf.OpJEQ|ebpf.SrcX) ||
			x[0].off == x[1].off || uint32(x[0].off-x[1].off) != 0 ||
			bound[i].r64.umax() > math.MaxUint32 {
			return
		}
		scalarSetConst(&bound[i], math.MaxUint32)
		isIv[1-i], isIv[2], low32[i] = false, false, false
		tripCarry = true
	}
	start := top.tripIndex.r64.base
	n0 := 0
	if isIv[0] && isIv[1] && isIv[2] {
		n0 = 4
	}
	for n := n0; n < 6; n++ {
		i := n / 2
		if !isIv[i] || !staysInLoop[n&1] || (isBodyJump && startIsRange[i]) {
			continue
		}
		e.thresholdsEpoch[e.insnIdx] = top.loop.leftoverEpoch
		// note_trips_left() takes the other operand as the bound
		if i < 2 && !tripCarry {
			e.ivOperand[e.insnIdx] = uint8(i + 1)
		}
		xv := uint64(x[i].coef)*(start-trip.off) + x[i].off
		if i == 2 && startIsRange[i] {
			v := int64(xv)
			if low32[i] {
				v = int64(int32(xv))
			}
			xv = uint64(clampDiffStart(&bound, v, x[i].coef))
		}
		op := loopCondOpcode(in, n&1 != 0, i)
		if tripCarry {
			if op == ebpf.OpJNE {
				op = ebpf.OpJGT
			} else {
				op = ebpf.OpJLE
			}
		}
		cnt := computeTripCount(x[i].coef, &xv, op, low32[i], bound[i])
		// its start is not known, so the trip index does not give its end
		if cnt != 0 && startIsRange[i] && i < 2 {
			e.addIvThreshold(top.loop, int64(xv), x[i].coef, thresholdSym, uint32(2*n))
			e.addIvThreshold(top.loop, int64(xv)+x[i].coef, x[i].coef, thresholdSym, uint32(2*n+1))
		}
		if cnt == 0 || cnt > maxTrips {
			continue
		}
		kind := thresholdExitJump
		if isBodyJump {
			kind = thresholdBodyJump
		}
		e.addIvThreshold(top.loop, int64(start+cnt), 1, kind, uint32(2*n))
		if isBodyJump {
			e.addIvThreshold(top.loop, int64(start+cnt+1), 1, kind, uint32(2*n+1))
		} else {
			top.exitThreshold = min(top.exitThreshold, start+cnt)
		}
	}
}
