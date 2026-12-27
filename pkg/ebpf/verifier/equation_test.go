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

import (
	"testing"

	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

func TestExprDivExact(t *testing.T) {
	// (6 * s + 10 - 4) / 2 = 3 * s + 3
	x := symExpr(6, 0, 10)
	if !exprDivExact(&x, 4, 2) || x != symExpr(3, 0, 3) {
		t.Errorf("(6s+10-4)/2 = %+v", x)
	}
	// (3 * s) / 2 is not an expr.
	y := symExpr(3, 0, 0)
	if exprDivExact(&y, 0, 2) {
		t.Errorf("(3s)/2 = %+v, want none", y)
	}
	if z := symExpr(1, 0, 0); exprDivExact(&z, 0, 0) {
		t.Error("division by 0")
	}
}

func TestIsolateSym(t *testing.T) {
	// 2 * s0 + s1 + 7 = 0 is s1 = -2 * s0 - 7: the sym with coef 1 goes first.
	se := symEquation{coef: [3]int64{2, 1, 0}, sym: [3]uint32{0, 1, 2}, off: 7}
	if !isolateSym(&se) {
		t.Fatal("no sym isolated")
	}
	if se.coef[0] != -1 || se.sym[0] != 1 || se.coef[1] != -2 || se.sym[1] != 0 ||
		int64(se.off) != -7 || se.sym[2] != noSym {
		t.Errorf("isolated: %+v", se)
	}
	// 2 * s3 + 2 * s3 = 4 * s3: no coefficient of 1 or -1.
	se = symEquation{coef: [3]int64{2, 2, 0}, sym: [3]uint32{3, 3, 4}}
	if isolateSym(&se) {
		t.Errorf("isolated %+v", se)
	}
}

func TestScalarScale(t *testing.T) {
	var s, d scalar
	scalarSetConst(&s, 5)
	scalarScale(&d, &s, 3)
	if !d.varOff.EqualsConst(15) {
		t.Errorf("5 * 3: %v", d.varOff)
	}
	scalarSetUnknown(&s)
	scalarScale(&d, &s, 3)
	if !scalarIsUnknown(&d) {
		t.Errorf("unknown * 3 (odd) is unknown, got r64=%+v", d.r64)
	}
	// An even factor leaves the low bits known: unknown * 4 is a multiple of 4.
	scalarScale(&d, &s, 4)
	if d.varOff.Value != 0 || d.varOff.Mask&3 != 0 {
		t.Errorf("unknown * 4: %v", d.varOff)
	}
}

func TestRefineFromProduct(t *testing.T) {
	// 4 * s is in 8..20 and s is in 0..100: s is in 2..5.
	var s, bounds scalar
	var eqs bpfEquations
	scalarSetUnknown(&s)
	s.r64 = cnum64FromURange(0, 100)
	scalarBoundsSync(&s)
	scalarSetUnknown(&bounds)
	bounds.r64 = cnum64FromURange(8, 20)
	scalarBoundsSync(&bounds)
	if !eqs.refineFromProduct(&s, 4, &bounds) {
		t.Fatal("s did not get smaller")
	}
	if s.r64.umin() < 2 || s.r64.umax() > 5 {
		t.Errorf("s = %d..%d, want within 2..5", s.r64.umin(), s.r64.umax())
	}
	if eqs.infeasible {
		t.Error("infeasible")
	}
	// 4 * s is in 1..3: there is no such s.
	scalarSetUnknown(&s)
	s.r64 = cnum64FromURange(0, 100)
	scalarBoundsSync(&s)
	scalarSetUnknown(&bounds)
	bounds.r64 = cnum64FromURange(1, 3)
	scalarBoundsSync(&bounds)
	eqs.refineFromProduct(&s, 4, &bounds)
	if !eqs.infeasible {
		t.Error("4 * s in 1..3 is feasible")
	}
}

func TestSymEquationTable(t *testing.T) {
	var e env
	e.eq = &eqEnv{}
	e.maxCost, e.passMaxCost, e.maxMem = 1<<40, 1<<40, 1<<40
	var eqs bpfEquations
	var b scalar
	scalarSetUnknown(&b)
	s0, s1 := e.newSym(&eqs, &b), e.newSym(&eqs, &b)
	if !varIsSym(s0) || !varIsSym(s1) || len(eqs.syms) != 2 {
		t.Fatalf("syms: %v %v", s0, s1)
	}
	// r1 = 4 * s0 + 8 and r2 = s1: the table is sorted by xreg.
	x2, x1 := symExpr(1, 1, 0), symExpr(4, 0, 8)
	e.setXregEquation(&eqs, makeXreg(0, 2), &x2, false)
	e.setXregEquation(&eqs, makeXreg(0, 1), &x1, false)
	if len(eqs.xregEqs) != 2 || eqs.xregEqs[0].xreg != makeXreg(0, 1) {
		t.Fatalf("xreg equations: %+v", eqs.xregEqs)
	}
	if xe := findXregEquation(&eqs, makeXreg(0, 1)); xe == nil || xe.coef != 4 || xe.off != 8 {
		t.Errorf("r1: %+v", xe)
	}
	// An expr without a sym deletes the equation.
	c := makeExpr(0, 0, 5)
	e.setXregEquation(&eqs, makeXreg(0, 1), &c, false)
	if findXregEquation(&eqs, makeXreg(0, 1)) != nil || len(eqs.xregEqs) != 1 {
		t.Errorf("r1 kept: %+v", eqs.xregEqs)
	}
	// s0 = s1 + 3 (0 = -s0 + s1 + 3) gives the difference of two exprs.
	e.eq.insnIdx = -1
	if !e.addSymEquation(&eqs, symEquation{coef: [3]int64{-1, 1, 0}, sym: [3]uint32{0, 1, noSym}, insnIdx: -1, off: 3}) {
		t.Fatal("equation not added")
	}
	a, bb := symExpr(1, 0, 0), symExpr(1, 1, 0)
	var pos equationPos
	var diff expr
	if !e.findNextDiff(&eqs, &a, &bb, &pos, &diff) || diff.coef != 0 || diff.off != 3 {
		t.Errorf("s0 - s1 = %+v", diff)
	}
}

func TestLoopTripCounts(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    []insn
	}{
		{"step 3", prog(movImm(0, 0), addImm(0, 3), jImm(ebpf.OpJLT, 0, 100, -2), movImm(0, 0), exit())},
		{"down", prog(movImm(0, 10), addImm(0, -1), jImm(ebpf.OpJSGT, 0, 0, -2), movImm(0, 0), exit())},
		{"ne", prog(movImm(0, 0), addImm(0, 1), jImm(ebpf.OpJNE, 0, 50, -2), movImm(0, 0), exit())},
	} {
		v := vfilter(t, tc.p)
		if v.err != nil {
			t.Errorf("%s: rejected: %v\n%s", tc.name, v.err, v.log)
		} else if len(v.res.Guarded) != 0 {
			t.Errorf("%s: Guarded = %v, want none", tc.name, v.res.Guarded)
		}
	}
	// An error in the body is still found, the equations do not hide it.
	bad := prog(movImm(0, 0), aluX(ebpf.OpADD, 0, 5), jImm(ebpf.OpJLT, 0, 100, -2), exit())
	vfilter(t, bad).reject(t, linuxerr.EACCES, "R5 !read_ok")
}

func accepted(t *testing.T, v verdict) {
	t.Helper()
	if v.err != nil {
		t.Fatalf("rejected: %v\nlog: %s", v.err, v.log)
	}
}

// toEnd is the placeholder offset of a jump to the end of an index test.
const toEnd = int16(-0x7000)

// indexTest is ONE_TEST of selftests/bpf/progs/verifier_equations.c: r6 is
// unknown, body leaves an index in r7, and r10 - size + r7 is written. The
// jumps with the offset toEnd go to "r0 = 0; exit".
func indexTest(size int32, body ...any) []insn {
	b := prog(body...)
	tail := prog(movReg(1, 10), addImm(1, -size), aluX(ebpf.OpADD, 1, 7), stImm(szB, 1, 0, 0))
	for i := range b {
		if b[i].Offset == toEnd {
			b[i].Offset = int16(len(b) - 1 - i + len(tail))
		}
	}
	return prog(call(helpers.FuncKtimeGetNS), movReg(6, 0), b, tail, movImm(0, 0), exit())
}

// TestEquationIndexes: the index fits into size bytes and not into size - 1.
// The bounds come from the equations of truncations and carries (expr_low_bits,
// refine_carry).
func TestEquationIndexes(t *testing.T) {
	const badIndex = "invalid variable-offset write to stack R1"
	for _, tc := range []struct {
		name string
		size int32
		body []any
	}{
		// u8 n; if ((u8)(n - 1) > 99) return; a[n]
		{"low 8 bits of sum", 101, []any{
			movReg(7, 6), aluK(ebpf.OpAND, 7, 255),
			mov32X(2, 7), alu32K(ebpf.OpADD, 2, -1), alu32K(ebpf.OpAND, 2, 255),
			jmp32K(ebpf.OpJGT, 2, 99, toEnd)}},
		// One number is truncated twice.
		{"same truncation twice", 101, []any{
			mov32X(7, 6), alu32K(ebpf.OpAND, 7, 0xffff),
			aluK(ebpf.OpAND, 6, 0xffff),
			jImm(ebpf.OpJGT, 6, 100, toEnd)}},
		// r7 is 2^32 - 8 .. 2^32 + 55, the index 2^32 + 55 - r7. "x != (u32)x" is a carry.
		{"carry", 56, []any{
			ldimm64(8, 0, 0x100000000), movReg(7, 6), aluK(ebpf.OpAND, 7, 63), aluX(ebpf.OpADD, 7, 8), addImm(7, -8),
			movReg(2, 7), aluK(ebpf.OpLSH, 2, 32), aluK(ebpf.OpRSH, 2, 32),
			jmpX(ebpf.OpJEQ, 2, 7, toEnd),
			aluX(ebpf.OpSUB, 7, 8), negR(7), addImm(7, 55)}},
		// A negative number is above U32_MAX too.
		{"borrow", 8, []any{
			movReg(7, 6), aluK(ebpf.OpAND, 7, 15), addImm(7, -8), mov32X(2, 7),
			jmpX(ebpf.OpJEQ, 2, 7, toEnd),
			addImm(7, 8)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			accepted(t, vfilter(t, indexTest(tc.size, tc.body...)))
		})
		t.Run(tc.name+" bad", func(t *testing.T) {
			vfilter(t, indexTest(tc.size-1, tc.body...)).reject(t, linuxerr.EINVAL, badIndex)
		})
	}
}

// TestEquationFillOfNarrowSpill: a 64-bit fill of a 32-bit spill takes its low
// bytes from the spilled register, so w2 is a copy of w8.
func TestEquationFillOfNarrowSpill(t *testing.T) {
	p := func(size int32) []insn {
		return prog(
			call(helpers.FuncKtimeGetNS), movReg(8, 0),
			call(helpers.FuncKtimeGetNS), movReg(7, 0),
			stx(szDW, 10, 7, -16), stx(szW, 10, 8, -16), ldx(szDW, 2, 10, -16), mov32X(2, 2),
			mov32X(3, 8), jImm(ebpf.OpJGT, 2, 63, 4),
			movReg(1, 10), addImm(1, -size), aluX(ebpf.OpADD, 1, 3), stImm(szB, 1, 0, 0),
			movImm(0, 0), exit())
	}
	accepted(t, vfilter(t, p(64)))
	vfilter(t, p(63)).reject(t, linuxerr.EINVAL, "invalid variable-offset write to stack R1")
}

// TestEquationsSubsumeSum: old keeps "r1 = s0, r2 = s1, s0 = s1 + s2" with s2 in
// 0..5, which no other equation uses. A state subsumes it if r1 - r2 is in
// 0..5 (check_sym_equation takes the range of the sum minus the other operand,
// the right way round).
func TestEquationsSubsumeSum(t *testing.T) {
	var e env
	e.eq = &eqEnv{}
	e.maxCost, e.passMaxCost, e.maxMem = 1<<40, 1<<40, 1<<40
	rng := func(lo, hi uint64) scalar {
		var s scalar
		scalarSetUnknown(&s)
		s.r64 = cnum64FromURange(lo, hi)
		scalarBoundsSync(&s)
		return s
	}
	state := func(r1, r2 scalar) *verifierState {
		f := &funcState{}
		f.regs[1] = regState{typ: scalarValue, scalar: r1}
		f.regs[2] = regState{typ: scalarValue, scalar: r2}
		return &verifierState{frame: []*funcState{f}}
	}
	old := state(rng(0, 100), rng(0, 100))
	var unknown scalar
	scalarSetUnknown(&unknown)
	old.equations = bpfEquations{
		syms: []scalar{unknown, unknown, rng(0, 5)},
		xregEqs: []xregEquation{
			{xreg: makeXreg(0, 1), coef: 1, sym: 0},
			{xreg: makeXreg(0, 2), coef: 1, sym: 1},
		},
		symEqs: []symEquation{{coef: [3]int64{-1, 1, 1}, sym: [3]uint32{0, 1, 2}, insnIdx: -1}},
	}
	for _, tc := range []struct {
		name   string
		r1, r2 scalar
		want   bool
	}{
		{"r1 - r2 in 0..5", rng(15, 19), rng(14, 15), true},
		// r2 - r1 is in 0..5: pruning here would be unsound.
		{"r1 - r2 in -5..0", rng(14, 15), rng(15, 19), false},
		{"r1 - r2 in -5..5", rng(15, 20), rng(15, 20), false},
	} {
		if got := e.equationsSubsume(old, state(tc.r1, tc.r2)); got != tc.want {
			t.Errorf("%s: subsumed = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestEquationCarryRejects: r2 is changed after it was cut to 32 bits, so
// "r2 == r7" does not show that r7 has no carry.
func TestEquationCarryRejects(t *testing.T) {
	carry := func(change []insn, test insn) []insn {
		return prog(ldimm64(8, 0, 0x100000000), movReg(7, 6), aluK(ebpf.OpAND, 7, 63),
			aluX(ebpf.OpADD, 7, 8), addImm(7, -8),
			movReg(2, 7), aluK(ebpf.OpLSH, 2, 32), aluK(ebpf.OpRSH, 2, 32), change, test,
			aluX(ebpf.OpSUB, 7, 8), negR(7), addImm(7, 55))
	}
	jeq64, jeq32 := jmpX(ebpf.OpJEQ, 2, 7, toEnd), raw(ebpf.ClassJMP32|ebpf.OpJEQ|ebpf.SrcX, 2, 7, toEnd, 0)
	for _, tc := range []struct {
		name   string
		change []insn
		test   insn
	}{
		{"next number", prog(alu32K(ebpf.OpADD, 2, 1)), jeq64},
		{"double", prog(raw(ebpf.ClassALU|ebpf.OpADD|ebpf.SrcX, 2, 2, 0, 0)), jeq64},
		{"sign extended", prog(aluK(ebpf.OpLSH, 2, 32), aluK(ebpf.OpARSH, 2, 32)), jeq64},
		{"16 bits", prog(aluK(ebpf.OpAND, 2, 0xffff)), jeq64},
		{"31 bits", prog(aluK(ebpf.OpAND, 2, 0x7fffffff)), jeq64},
		{"32-bit jump", prog(alu32K(ebpf.OpADD, 2, 1)), jeq32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vfilter(t, indexTest(56, carry(tc.change, tc.test))).
				reject(t, linuxerr.EINVAL, "invalid variable-offset write to stack R1")
		})
	}
}
