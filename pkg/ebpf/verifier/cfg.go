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

// check_cfg and the successor-based postorder of kernel/bpf/cfg.c (Linux
// a79543c1), for a program of one function: no pseudo calls and no gotox.

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// Edge and node labels of cfg.c's depth-first search.
const (
	cfgDiscovered  = 0x10
	cfgExplored    = 0x20
	cfgFallthrough = 1
	cfgBranch      = 2

	doneExploring = 0
	keepExploring = 1
)

type cfg struct {
	state []int
	stack []int
	cur   int
}

func isLdimm64(in *linux.EBPFInstruction) bool {
	return in.Code == ebpf.ClassLD|ebpf.ModeIMM|ebpf.SizeDW
}

// markJumpTarget is mark_jump_target: the instruction has more than one way
// in (the join points of the main pass).
func (e *env) markJumpTarget(w int) {
	if w >= 0 && w < len(e.jmpPoint) {
		e.jmpPoint[w] = true
	}
}

// pushInsn is push_insn: t is the current instruction, w the next one and e
// the edge. Back-edges are allowed (the load is privileged).
func (e *env) pushInsn(t, w, edge int) (int, error) {
	c := &e.cfg
	if edge == cfgFallthrough && c.state[t] >= cfgDiscovered|cfgFallthrough {
		return doneExploring, nil
	}
	if edge == cfgBranch && c.state[t] >= cfgDiscovered|cfgBranch {
		return doneExploring, nil
	}
	if w < 0 || w >= len(e.raw) {
		e.log.printf("jump out of range from insn %d to %d\n", t, w)
		return 0, linuxerr.EINVAL
	}
	if edge == cfgBranch {
		e.markJumpTarget(w)
	}
	switch {
	case c.state[w] == 0:
		// tree-edge
		c.state[t] = cfgDiscovered | edge
		c.state[w] = cfgDiscovered
		if c.cur >= len(e.raw) {
			return 0, linuxerr.E2BIG
		}
		c.stack[c.cur] = w
		c.cur++
		return keepExploring, nil
	case c.state[w]&0xf0 == cfgDiscovered:
		// back-edge: allowed for privileged loads (bpf_capable).
		return doneExploring, nil
	case c.state[w] == cfgExplored:
		// forward- or cross-edge
		c.state[t] = cfgDiscovered | edge
	default:
		e.log.printf("verifier bug: insn state internal bug\n")
		return 0, linuxerr.EFAULT
	}
	return doneExploring, nil
}

// visitInsn is visit_insn.
func (e *env) visitInsn(t int) (int, error) {
	in := &e.raw[t]
	class := in.Code & 7
	// All non-branch instructions have a single fall-through edge.
	if class != ebpf.ClassJMP && class != ebpf.ClassJMP32 {
		sz := 1
		if isLdimm64(in) {
			sz = 2
		}
		return e.pushInsn(t, t+sz, cfgFallthrough)
	}
	switch in.Code & 0xf0 {
	case ebpf.OpEXIT:
		return doneExploring, nil
	case ebpf.OpCALL:
		// visit_func_call_insn without a callee: helper calls fall through.
		return e.pushInsn(t, t+1, cfgFallthrough)
	case ebpf.OpJA:
		// Unconditional jump with a single edge.
		ret, err := e.pushInsn(t, t+int(jmpOffset(in))+1, cfgFallthrough)
		if err != nil || ret != 0 {
			return ret, err
		}
		e.markJumpTarget(t + int(jmpOffset(in)) + 1)
		return ret, nil
	}
	// Conditional jump with two edges.
	ret, err := e.pushInsn(t, t+1, cfgFallthrough)
	if err != nil || ret != 0 {
		return ret, err
	}
	return e.pushInsn(t, t+int(in.Offset)+1, cfgBranch)
}

// checkCFG is bpf_check_cfg: a non-recursive depth-first search for
// unreachable instructions and jumps into the middle of an LD_IMM64. Loops
// (back-edges) are the main pass's business.
func (e *env) checkCFG() error {
	n := len(e.raw)
	e.cfg = cfg{state: make([]int, n), stack: make([]int, n)}
	e.jmpPoint = make([]bool, n)
	c := &e.cfg

	c.state[0] = cfgDiscovered
	c.stack[0] = 0
	c.cur = 1
	for c.cur > 0 {
		t := c.stack[c.cur-1]
		ret, err := e.visitInsn(t)
		if err != nil {
			return err
		}
		switch ret {
		case doneExploring:
			c.state[t] = cfgExplored
			c.cur--
		case keepExploring:
		default:
			e.log.printf("verifier bug: visit_insn internal bug\n")
			return linuxerr.EFAULT
		}
	}

	for i := 0; i < n; i++ {
		if c.state[i] != cfgExplored {
			e.log.printf("unreachable insn %d\n", i)
			return linuxerr.EINVAL
		}
		if isLdimm64(&e.raw[i]) {
			if c.state[i+1] != 0 {
				e.log.printf("jump into the middle of ldimm64 insn %d\n", i)
				return linuxerr.EINVAL
			}
			i++ // skip the second half of ldimm64
		}
	}
	return nil
}

// insnSuccessors is bpf_insn_successors: the instructions that can follow t.
func (e *env) insnSuccessors(t int) []int {
	in := &e.raw[t]
	class := in.Code & 7
	if isLdimm64(in) {
		return []int{t + 2}
	}
	if class == ebpf.ClassLD && (in.Code&0xe0 == ebpf.ModeABS || in.Code&0xe0 == ebpf.ModeIND) {
		// A failed load returns from the program: a hidden edge to its exit.
		if e.exitIdx >= 0 {
			return []int{t + 1, e.exitIdx}
		}
		return []int{t + 1}
	}
	if class != ebpf.ClassJMP && class != ebpf.ClassJMP32 {
		return []int{t + 1}
	}
	switch in.Code & 0xf0 {
	case ebpf.OpEXIT:
		return nil
	case ebpf.OpCALL:
		return []int{t + 1}
	case ebpf.OpJA:
		return []int{t + int(jmpOffset(in)) + 1}
	}
	return []int{t + 1, t + int(in.Offset) + 1}
}

// computePostorder is bpf_compute_postorder for the one function: the
// instructions in depth-first postorder from the entry.
func (e *env) computePostorder() {
	n := len(e.raw)
	e.postorderNum = make([]int, n)
	e.postorder = e.postorder[:0]
	traversed := make([]bool, n)
	next := make([]int, n)
	stack := []int{0}
	traversed[0] = true
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		succ := e.insnSuccessors(cur)
		if next[cur] == len(succ) {
			e.postorderNum[cur] = len(e.postorder)
			e.postorder = append(e.postorder, cur)
			stack = stack[:len(stack)-1]
			continue
		}
		s := succ[next[cur]]
		if !traversed[s] {
			traversed[s] = true
			stack = append(stack, s)
			continue
		}
		next[cur]++
	}
}
