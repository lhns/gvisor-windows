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

// Tests of loops (ADR 0080 stage 3): bpf_compute_loops, the loop stack, the
// leftover with widening, peeled trips and the limits. The verdicts are
// derived from the a79543c1 source by hand; more programs are rejected than
// accepted.

import (
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// countUp is r0 = 0; do r0++ while r0 < n; return 0. The loop header is 1.
func countUp(n int32) []insn {
	return prog(movImm(0, 0), addImm(0, 1), jImm(ebpf.OpJLT, 0, n, -2), movImm(0, 0), exit())
}

func verifyOpts(insns []insn, o testOpts) verdict {
	req := &Request{Type: linux.BPF_PROG_TYPE_SOCKET_FILTER, Insns: insns, LogLevel: 1, LogSize: 1 << 16}
	res, log, err := verifyWith(req, o)
	return verdict{res, string(log), err}
}

func TestLoopAccepted(t *testing.T) {
	v := vfilter(t, countUp(10))
	if v.err != nil {
		t.Fatalf("rejected: %v\n%s", v.err, v.log)
	}
	// No equations yet: no trip count, the loop gets may_goto.
	if g := v.res.Guarded; len(g) != 1 || g[0] != 1 {
		t.Errorf("Guarded = %v, want [1]", g)
	}
	// The same with a counter that has no bound but zero.
	if v := vfilter(t, prog(movImm(0, 0), addImm(0, 1), jImm(ebpf.OpJNE, 0, 0, -2), exit())); v.err != nil {
		t.Errorf("rejected: %v\n%s", v.err, v.log)
	}
	// Nested loops: r2 is the outer counter, r0 the inner one.
	nested := prog(movImm(2, 0), movImm(0, 0), addImm(0, 1), jImm(ebpf.OpJLT, 0, 5, -2),
		addImm(2, 1), jImm(ebpf.OpJLT, 2, 5, -5), movImm(0, 0), exit())
	v = vfilter(t, nested)
	if v.err != nil {
		t.Fatalf("nested: rejected: %v\n%s", v.err, v.log)
	}
	if g := v.res.Guarded; len(g) != 2 {
		t.Errorf("nested: Guarded = %v, want both loops", g)
	}
}

func TestLoopNeverExits(t *testing.T) {
	v := vfilter(t, prog(movImm(0, 0), ja(-2)))
	v.reject(t, linuxerr.EINVAL, "loop at insn 0 never exits")
	// An inner loop that never exits.
	v = vfilter(t, prog(movImm(2, 0), movImm(0, 0), addImm(0, 1), ja(-2)))
	v.reject(t, linuxerr.EINVAL, "never exits")
}

func TestLoopBodyErrors(t *testing.T) {
	// An error in the body is the error of the program.
	vfilter(t, prog(movImm(0, 0), aluX(ebpf.OpADD, 0, 5), jImm(ebpf.OpJLT, 0, 10, -2), exit())).
		reject(t, linuxerr.EACCES, "R5 !read_ok")
	// The counter, widened, is no bound for an access to the stack.
	v := vfilter(t, prog(movImm(3, 0), movReg(2, 10), aluX(ebpf.OpADD, 2, 3), ldx(szDW, 1, 2, -8),
		addImm(3, -1), jImm(ebpf.OpJNE, 3, 0, -5), movImm(0, 0), exit()))
	v.reject(t, linuxerr.EACCES, "")
	// Writing the frame pointer in a loop.
	vfilter(t, prog(movImm(0, 0), addImm(10, 1), jImm(ebpf.OpJLT, 0, 10, -2), exit())).
		reject(t, linuxerr.EACCES, "frame pointer is read only")
	// A pointer the loop moves by a register.
	if v := vfilter(t, prog(movImm(0, 0), movReg(2, 10), addImm(2, -8), stImm(szDW, 2, 0, 1),
		addImm(0, 1), jImm(ebpf.OpJLT, 0, 10, -3), movImm(0, 0), exit())); v.err != nil {
		t.Errorf("rejected: %v\n%s", v.err, v.log)
	}
}

// nestedLoops is n loops, each with its own tail, innermost first.
func nestedLoops(n int) []insn {
	p := prog(movImm(2, 0))
	for i := 0; i < n; i++ {
		p = append(p, addImm(2, 1))
	}
	for j := 0; j < n; j++ {
		start := 1 + n + j
		target := 1 + n - 1 - j
		p = append(p, jImm(ebpf.OpJNE, 2, 0, int16(target-start-1)))
	}
	return append(p, movImm(0, 0), exit())
}

func TestLoopNesting(t *testing.T) {
	vfilter(t, nestedLoops(17)).reject(t, linuxerr.E2BIG, "Too many nested loops at")
	if v := vfilter(t, nestedLoops(3)); v.err != nil {
		t.Errorf("3 nested loops: %v\n%s", v.err, v.log)
	}
}

func TestLoopLimits(t *testing.T) {
	v := verifyOpts(countUp(1000), testOpts{maxCost: 1000})
	v.reject(t, linuxerr.E2BIG, "BPF program is too complex: cost")
	v = verifyOpts(countUp(1000), testOpts{maxMem: 1})
	v.reject(t, linuxerr.E2BIG, "memory")
	if v := verifyOpts(countUp(10), testOpts{}); v.err != nil {
		t.Errorf("limits of the load: %v", v.err)
	}
}

func TestLoopPeeled(t *testing.T) {
	// Peeled trips are kept apart; a loop that ends within them has no
	// leftover and no guard.
	v := verifyOpts(countUp(10), testOpts{peel: 20})
	if v.err != nil {
		t.Fatalf("peel 20: %v\n%s", v.err, v.log)
	}
	if len(v.res.Guarded) != 0 {
		t.Errorf("peel 20: Guarded = %v, want none", v.res.Guarded)
	}
	for _, peel := range []uint32{1, 2, 3} {
		v := verifyOpts(countUp(10), testOpts{peel: peel})
		if v.err != nil {
			t.Fatalf("peel %d: %v\n%s", peel, v.err, v.log)
		}
		if len(v.res.Guarded) != 1 {
			t.Errorf("peel %d: Guarded = %v, want [1]", peel, v.res.Guarded)
		}
	}
	// An error in a peeled trip is found.
	bad := prog(movImm(0, 0), aluX(ebpf.OpADD, 0, 5), jImm(ebpf.OpJLT, 0, 10, -2), exit())
	verifyOpts(bad, testOpts{peel: 3}).reject(t, linuxerr.EACCES, "R5 !read_ok")
}

func TestLoopLog(t *testing.T) {
	req := &Request{Type: linux.BPF_PROG_TYPE_SOCKET_FILTER, Insns: countUp(10), LogLevel: 2, LogSize: 1 << 20}
	_, log, err := Verify(req)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"loop at 1\n", "backedge from 2, latch at 2", "first exit to 3", "entering loop 1", "no trip count"} {
		if !strings.Contains(string(log), want) {
			t.Errorf("log lacks %q", want)
		}
	}
}

func TestIdoms(t *testing.T) {
	// 0 -> 1 -> 2 -> 3, and 2 -> 1 (the loop).
	e := &env{raw: countUp(10)}
	e.exitIdx = -1
	e.computePostorder()
	e.computeIdoms()
	want := []int{-1, 0, 1, 2, 3}
	for i, w := range want {
		if e.idoms[i] != w {
			t.Errorf("idom[%d] = %d, want %d", i, e.idoms[i], w)
		}
	}
}
