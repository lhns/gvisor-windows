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
