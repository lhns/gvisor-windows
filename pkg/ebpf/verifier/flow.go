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

// The main pass is a fixpoint over the control flow graph: kernel/bpf/flow.c
// at Linux a79543c1 (bpf_flow_prepare, flow_compute_order, bpf_flow_deliver,
// flow_add, flow_prune_or_join, bpf_flow_next, bpf_check_limits) and
// bpf_compute_predecessors of loops.c (the bb_end marks).
//
//	pending --next--> check basic block --> join point --subsumed--> prune
//	   ^                                        |
//	   +---------- new, or joined, or kept apart+
//
// Cut from the source, because the CFG here has no loop and one function:
// the loop stack, peeled trips and leftovers (FLOW_LEFTOVER, FLOW_PEELED),
// instances, groups and calls (FLOW_FUNC_ENTRY/EXIT, bpf_flow_call,
// bpf_flow_exit), path-sensitive runs, the hash and interval tree of
// flow_find (a per-insn list with bpf_same_join_key is the same set of
// candidates; the order in which candidates are visited does not change the
// states that result, the source sorts them by a random hash), and
// flow_keep (it is false for every state without loops and calls).
//
// bpf_must_keep_apart is false in pass 0 (see mustKeepApart); the hash of
// flow_find keeps states with different live types apart (liveness.go).

import (
	"container/heap"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// Costs and limits, include/linux/bpf_verifier.h. Only the maximum of
// bpf_check_limits is enforced; the memory and per-pass limits belong to
// stage 3 (they matter for loops).
const (
	costScan  = 1
	costCopy  = 4
	costXreg  = 16
	costInsn  = 128
	costState = 512
	maxCost   = uint64(1) << 33
)

func (e *env) addCost(cnt uint64, weight uint64) { e.cost += cnt * weight }

// checkLimits is bpf_check_limits.
func (e *env) checkLimits() error {
	if e.cost <= maxCost {
		return nil
	}
	e.log.printf("BPF program is too complex: cost %d of %d, memory 0 of 0\n", e.cost, maxCost)
	return linuxerr.E2BIG
}

// errNoMorePending is -ENOENT of bpf_flow_next: nothing is pending.
var errNoMorePending = linuxerr.ENOENT

type flowState struct {
	st          *verifierState
	seq         uint32
	prevInsnIdx int
	pending     bool
	inTree      bool
	heapIdx     int
	pos         int
	kind        flowKind
}

type flowKind int

const (
	flowAt    flowKind = iota // before the insn
	flowAgain                 // the same, it meets no state
)

// pendingQueue orders pending states as flow_less does: by the position of
// the insn in the order, then by creation (a speculative state goes after
// the others; there is none in a privileged load).
type pendingQueue []*flowState

func (q pendingQueue) Len() int { return len(q) }
func (q pendingQueue) Less(i, j int) bool {
	a, b := q[i], q[j]
	if a.pos != b.pos {
		return a.pos < b.pos
	}
	if a.st.speculative != b.st.speculative {
		return b.st.speculative
	}
	return a.seq < b.seq
}
func (q pendingQueue) Swap(i, j int) {
	q[i], q[j] = q[j], q[i]
	q[i].heapIdx = i
	q[j].heapIdx = j
}
func (q *pendingQueue) Push(x any) {
	s := x.(*flowState)
	s.heapIdx = len(*q)
	*q = append(*q, s)
}
func (q *pendingQueue) Pop() any {
	old := *q
	s := old[len(old)-1]
	*q = old[:len(old)-1]
	return s
}

// flow is struct bpf_flow.
type flow struct {
	// Computed once.
	pos        []int  // position of the insn in the order, -1: not in it
	bbStarts   []bool // insn starts a basic block
	joinPoints []bool // more than one edge leads to the insn

	// Of the check.
	tree       map[int][]*flowState // state_tree, by insn
	nrStates   []uint32             // per insn
	pending    pendingQueue
	seq        uint32
	liveStates uint32
}

// isCfgJump is is_cfg_jump of loops.c.
func isCfgJump(in *linux.EBPFInstruction) bool {
	class := in.Code & 7
	return (class == ebpf.ClassJMP || class == ebpf.ClassJMP32) && in.Code&0xf0 != ebpf.OpCALL
}

// flowPrepare is bpf_flow_prepare (with flow_compute_order and the bb_end
// marks of bpf_compute_predecessors).
func (e *env) flowPrepare() {
	n := len(e.raw)
	f := &flow{
		pos:        make([]int, n),
		bbStarts:   make([]bool, n),
		joinPoints: make([]bool, n),
		tree:       make(map[int][]*flowState),
		nrStates:   make([]uint32, n),
	}
	e.flow = f

	numPreds := make([]int, n)
	for i := 0; i < n; i++ {
		for _, s := range e.insnSuccessors(i) {
			numPreds[s]++
		}
		if isLdimm64(&e.raw[i]) {
			i++
		}
	}
	bbEnd := make([]bool, n)
	for i := 0; i < n; i++ {
		succ := e.insnSuccessors(i)
		bbEnd[i] = len(succ) > 1 || (len(succ) == 1 && numPreds[succ[0]] > 1) || isCfgJump(&e.raw[i])
		if isLdimm64(&e.raw[i]) {
			i++
		}
	}

	pred := make([]bool, n)
	for i := 0; i < n; i++ {
		for _, s := range e.insnSuccessors(i) {
			if pred[s] {
				f.joinPoints[s] = true
			}
			pred[s] = true
			if bbEnd[i] {
				f.bbStarts[s] = true
			}
		}
		if isLdimm64(&e.raw[i]) {
			i++
		}
	}
	// The entry of the function.
	f.joinPoints[0] = true
	for i := range f.bbStarts {
		f.bbStarts[i] = f.bbStarts[i] || f.joinPoints[i]
	}

	// flow_compute_order without loops: reverse post order, a topological
	// order of the graph.
	for i := range f.pos {
		f.pos[i] = -1
	}
	for i, p := 0, 0; i < len(e.postorder); i++ {
		f.pos[e.postorder[len(e.postorder)-1-i]] = p
		p++
	}
}

// newFlowState is flow_new_state.
func (e *env) newFlowState(prevInsnIdx int) *flowState {
	f := e.flow
	f.seq++
	s := &flowState{seq: f.seq, prevInsnIdx: prevInsnIdx}
	e.addCost(1, costState)
	e.totalStates++
	f.liveStates++
	if f.liveStates > e.peakStates {
		e.peakStates = f.liveStates
	}
	return s
}

func (f *flow) clearPending(s *flowState) {
	if !s.pending {
		return
	}
	heap.Remove(&f.pending, s.heapIdx)
	s.pending = false
}

// unlink is flow_unlink.
func (f *flow) unlink(s *flowState) {
	f.clearPending(s)
	if !s.inTree {
		return
	}
	insn := s.st.insnIdx
	f.nrStates[insn]--
	l := f.tree[insn]
	for i, t := range l {
		if t == s {
			f.tree[insn] = append(l[:i:i], l[i+1:]...)
			break
		}
	}
	s.inTree = false
}

// freeState is flow_free_state.
func (f *flow) freeState(s *flowState) {
	f.unlink(s)
	f.liveStates--
}

// link is flow_link: flow_insert and flow_set_pending.
func (e *env) link(s *flowState) {
	f := e.flow
	insn := s.st.insnIdx
	f.tree[insn] = append(f.tree[insn], s)
	s.inTree = true
	f.nrStates[insn]++
	if f.nrStates[insn] > e.maxStatesPerInsn {
		e.maxStatesPerInsn = f.nrStates[insn]
	}
	s.pos = f.pos[insn]
	s.pending = true
	heap.Push(&f.pending, s)
}

// sameJoinKeyStates is flow_same_join_key.
func (e *env) sameJoinKeyStates(t, s *flowState) bool {
	e.addCost(uint64(xregCount(t.st)+len(t.st.refs)), costCopy)
	return t.kind == s.kind && t.st.insnIdx == s.st.insnIdx && sameJoinKey(t.st, s.st) &&
		!e.liveTypesApart(t.st, s.st)
}

// mustKeepApart is bpf_must_keep_apart. It is false until an error gives the
// pass data_deps (precision.data_deps is nil in pass 0, so bpf_compare_states
// has nothing to compare; later passes are stage 4). What keeps states apart in
// pass 0 is the hash of flow_find: bpf_hash_live_types, see sameJoinKeyStates.
func (e *env) mustKeepApart(old, new *verifierState) bool { return false }

// pruneOrJoin is flow_prune_or_join for a state outside of any loop. All
// states arrive here. s is
//   - pruned, if a state subsumes it,
//   - joined with a state, unless the join rule keeps them apart,
//   - pending otherwise.
func (e *env) pruneOrJoin(s *flowState) error {
	f := e.flow
	insnIdx, prev := s.st.insnIdx, s.prevInsnIdx
	var err error
again:
	if err == nil {
		err = e.checkLimits()
	}
	if err != nil {
		f.freeState(s)
		return err
	}
	for _, t := range append([]*flowState(nil), f.tree[insnIdx]...) {
		if !t.inTree || !e.sameJoinKeyStates(t, s) {
			continue
		}
		if e.mustKeepApart(t.st, s.st) {
			continue
		}
		subsumed := e.stateSubsumes(t.st, s.st)
		if !subsumed && t.st.speculative != s.st.speculative {
			continue
		}
		if subsumed {
			if e.log.level&logLevel2 != 0 {
				e.log.printf("from %d to %d: pruned\n", prev, insnIdx)
			}
			f.freeState(s)
			return nil
		}
		// What grows in a loop is widened, it is not replaced: no loop here.
		if e.stateSubsumes(s.st, t.st) {
			f.freeState(t)
			continue
		}
		f.unlink(t)
		err = e.statesJoin(t.st, s.st)
		s.st, t.st = t.st, s.st
		s.st.lastInsnIdx = prev
		f.freeState(t)
		// Another state can subsume the join, or have a join with it.
		goto again
	}
	e.link(s)
	return nil
}

// flowAdd is flow_add for a state outside of any loop.
func (e *env) flowAdd(s *flowState) error {
	s.kind = flowAt
	return e.pruneOrJoin(s)
}

// flowDeliver is bpf_flow_deliver: st gets to insnIdx. The flow takes it
// (the caller must not use it again). again: the insn is checked again, for
// a part of the values. There is no join.
func (e *env) flowDeliver(st *verifierState, insnIdx, prevInsnIdx int, again bool) error {
	if insnIdx < 0 || insnIdx >= len(e.raw) {
		e.log.printf("invalid insn idx %d insn_cnt %d\n", insnIdx, len(e.raw))
		return linuxerr.EFAULT
	}
	s := e.newFlowState(prevInsnIdx)
	s.st = st
	st.insnIdx = insnIdx
	st.lastInsnIdx = prevInsnIdx
	if err := e.cleanVerifierState(st); err != nil {
		e.flow.freeState(s)
		return err
	}
	if again {
		s.kind = flowAgain
		e.link(s)
		return nil
	}
	return e.flowAdd(s)
}

// flowNext is bpf_flow_next: make the next pending state the current one.
// Returns errNoMorePending when nothing is pending.
//
// flow_keep is false for every state here (no loop, no call), so the state
// leaves the flow: flow_unlink, then swap into env->cur_state.
func (e *env) flowNext() (prevInsnIdx int, err error) {
	f := e.flow
	if len(f.pending) == 0 {
		return 0, errNoMorePending
	}
	s := heap.Pop(&f.pending).(*flowState)
	s.pending = false
	e.insnIdx = s.st.insnIdx
	prevInsnIdx = s.prevInsnIdx
	f.unlink(s)
	e.curState = s.st
	// All ids have names (renumberIDs at delivery).
	e.idGen = 0
	f.liveStates--
	return prevInsnIdx, nil
}

// addCostAndCheck is bpf_add_cost_and_check.
func (e *env) addCostAndCheck(cnt, weight uint64) error {
	e.addCost(cnt, weight)
	return e.checkLimits()
}
