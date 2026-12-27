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

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
)

// depsProg is the program of the comment of bpf_compute_deps in precision.c
// (Linux a79543c1): insn k of the comment is index k-1, insn 15 is the exit.
func depsProg() []insn {
	return prog(
		raw(ebpf.ClassLDX|ebpf.ModeMEM|ebpf.SizeW, 6, 1, 0, 0), // 1: r6 = ctx->idx
		movImm(7, 0),              // 2
		jImm(ebpf.OpJLE, 6, 7, 1), // 3
		movImm(7, -22),            // 4
		movImm(8, 1),              // 5
		jImm(ebpf.OpJEQ, 9, 0, 1), // 6
		movImm(8, 2),              // 7
		jImm(ebpf.OpJEQ, 8, 3, 6), // 8: control seed r8
		jImm(ebpf.OpJNE, 7, 0, 5), // 9: control seed r7
		movReg(2, 6),              // 10
		raw(ebpf.ClassALU64|ebpf.OpLSH, 2, 0, 0, 3), // 11
		movImm(3, 0), // 12: r3 = map value
		raw(ebpf.ClassALU64|ebpf.OpADD|ebpf.SrcX, 3, 2, 0, 0),   // 13
		raw(ebpf.ClassLDX|ebpf.ModeMEM|ebpf.SizeDW, 0, 3, 0, 0), // 14: data seed r3
		exit(),
	)
}

// TestComputeDepsExample checks the table of the comment: for each insn the
// registers of the data and the control deps before it.
func TestComputeDepsExample(t *testing.T) {
	req := &Request{Type: linux.BPF_PROG_TYPE_SOCKET_FILTER, Insns: depsProg()}
	l, err := newLog(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(req, l, testOpts{})
	if err := e.checkStructure(); err != nil {
		t.Fatal(err)
	}
	if err := e.prepare(); err != nil {
		t.Fatal(err)
	}
	e.precisionInit()
	n := len(e.raw)
	seeds := func(idx ...int) bitset {
		b := make(bitset, n+1)
		for _, i := range idx {
			b[i] = true
		}
		return b
	}
	data, control := make([]xmask, n), make([]xmask, n)
	if err := e.computeDeps(data, seeds(13)); err != nil {
		t.Fatal(err)
	}
	if err := e.computeDeps(control, seeds(7, 8)); err != nil {
		t.Fatal(err)
	}
	r := func(regs ...int) (m uint64) {
		for _, i := range regs {
			m |= 1 << i
		}
		return m
	}
	// insn 1 to 14: data, control
	want := [14][2]uint64{
		{r(1), 0}, {r(6), 0}, {r(6), r(7)}, {r(6), 0}, {r(6), r(7)}, {r(6), r(7, 8)}, {r(6), r(7)},
		{r(6), r(7, 8)}, {r(6), r(7)}, {r(6), 0}, {r(2), 0}, {r(2), 0}, {r(2, 3), 0}, {r(3), 0},
	}
	for i, w := range want {
		if got := data[i][0] & xregRegs; got != w[0] {
			t.Errorf("insn %d: data deps %#x, want %#x", i+1, got, w[0])
		}
		if got := control[i][0] & xregRegs; got != w[1] {
			t.Errorf("insn %d: control deps %#x, want %#x", i+1, got, w[1])
		}
	}
}

// TestJoinRuleTable is the table of the comment of bpf_must_keep_apart: two
// states at one insn, r6 and r7 differ by the given values.
func TestJoinRuleTable(t *testing.T) {
	req := &Request{Type: linux.BPF_PROG_TYPE_SOCKET_FILTER, Insns: prog(movImm(0, 0), exit())}
	l, err := newLog(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(req, l, testOpts{})
	if err := e.checkStructure(); err != nil {
		t.Fatal(err)
	}
	e.precisionInit()
	if err := e.allocMasks(); err != nil {
		t.Fatal(err)
	}
	rng := func(lo, hi uint64) regState {
		var r regState
		markRegUnknown(&r)
		r.r64 = cnum64FromURange(lo, hi)
		scalarBoundsSync(&r.scalar)
		return r
	}
	state := func(r6, r7, r8 regState) *verifierState {
		f := &funcState{}
		initFuncState(f, 0, 0, 0)
		f.regs[6], f.regs[7], f.regs[8] = r6, r7, r8
		return &verifierState{frame: []*funcState{f}}
	}
	maskOf := func(regs ...int) (m xmask) {
		for _, r := range regs {
			m.set(r)
		}
		return m
	}
	same := rng(1, 1)
	for _, tc := range []struct {
		name          string
		data, control xmask
		old, new      *verifierState
		want          bool
	}{
		{"data and control dep", maskOf(6), maskOf(7),
			state(rng(0, 7), rng(0, 0), same), state(rng(8, 1<<20), rng(1<<40, 1<<40), same), true},
		{"two data deps", maskOf(6, 7), xmask{},
			state(rng(0, 7), rng(0, 0), same), state(rng(8, 9), rng(50, 60), same), true},
		{"one data dep with a gap", maskOf(6), xmask{},
			state(rng(0, 1), same, same), state(rng(100, 100), same, same), true},
		{"one data dep without a gap", maskOf(6), xmask{},
			state(rng(0, 7), same, same), state(rng(8, 9), same, same), false},
		{"control deps only", xmask{}, maskOf(7),
			state(same, rng(0, 0), same), state(same, rng(1<<40, 1<<40), same), false},
		{"other regs only", maskOf(6), maskOf(7),
			state(same, same, rng(0, 3)), state(same, same, rng(9, 12)), false},
	} {
		e.prec.data[0], e.prec.control[0] = tc.data, tc.control
		if got := e.mustKeepApart(tc.old, tc.new, joinPointPlain, nil); got != tc.want {
			var c stateCmp
			e.compareStates(tc.old, tc.new, nil, nil, &c)
			t.Errorf("%s: mustKeepApart = %v, want %v (cmp %+v, have %v, r6 %+v)", tc.name, got, tc.want, c, e.prec.have, tc.old.frame[0].regs[6].scalar)
		}
	}
}
