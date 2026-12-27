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

// Loops of the control flow graph: kernel/bpf/loops.c at Linux a79543c1
// (bpf_compute_idoms, bpf_compute_loops, bpf_loop_at_index,
// bpf_is_nested_loop, bpf_insn_leaves_loop, find_latch, check_loop_depth), and
// flow_compute_order of flow.c.
//
// Cut from the source, because the program has one function, no may_goto, no
// iterator and no callback:
//   - the loops of callbacks and of recursion (BPF_LOOP_CALLBACK and
//     BPF_LOOP_RECURSION), subprogram starts;
//   - bpf_loop_spine_end and the placement of the guards of may_goto
//     (flow_place_guards): a guard is only recorded, see Result.Guarded;
//     rt_bounded is false for every loop (only may_goto and iterators stop a
//     loop at run time);
//   - the thresholds of the constants of a loop (bpf_loop_collect_thresholds
//     and bpf_loop_thresholds_below): join_range reads them only for an xreg
//     that is in data_deps, which exists after the first error (stage 4).

import (
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

const (
	// maxBackedges is MAX_BACKEDGES.
	maxBackedges = 16
	// loopStackSize is LOOP_STACK_SIZE.
	loopStackSize = 16
	// maxTrips is BPF_MAX_TRIPS: a loop that can make more trips gets
	// may_goto.
	maxTrips = uint64(1) << 32
)

type backedge struct {
	from int
	// latch is the nearest conditional jump of the loop that dominates from
	// and leaves it, or -1.
	latch int
}

// loopPerPass is struct bpf_loop_per_pass, as far as pass 0 uses it.
type loopPerPass struct {
	needsGuard   bool   // see flowNeedsGuard
	tripBound    uint64 // the most trips that a state of a pruned cycle made, see flowCheckTripCounts
	hasLeftover  bool   // the peeled trips were not enough
	peelPruned   bool   // see flowPrunePeeled
	lastPeeled   uint32 // last_peeled_trip, see flowKeepPeeled
	peeledCnt    uint32 // trips that the pass peeled
	noGuardEdges bool
	// a check failed in a state that the loop kept apart, with no other suspect
	hasUnproven      bool
	starves, starved bool   // see chargeLoops
	cost             uint64 // for the states that the loop keeps apart
}

// loopPrecision is struct bpf_loop_precision: what one pass gives to the next
// pass.
type loopPrecision struct {
	peelCnt       uint32 // trips before the leftover
	budget        uint64 // while loopPerPass.cost is not above it
	maxPeelCnt    uint32 // peel up to this trip
	peeledApart   bool   // the join rule holds for states that start a peeled trip
	disjointApart bool   // disjoint values in data_deps stay apart, also in the leftover
	noPeelPrune   bool   // a larger earlier trip does not prune, see flowPrunePeeled
}

// loop is struct bpf_loop of a loop of jumps.
type loop struct {
	header      int
	backedges   []backedge
	overflow    bool // more than maxBackedges (backedges_overflow)
	exitTo      int  // where the first edge that leaves the loop goes, or -1
	irreducible bool
	// rtBounded: every trip goes through an insn that stops the loop at run
	// time. Nothing here does (no may_goto, no iterator).
	rtBounded bool
	nrInsns   uint32 // insns in the loop, nested loops included

	// What a later pass gives to the next (precision.c): the trips that are
	// peeled. Pass 0 peels none.
	loopPrecision
	undo, kept, good loopPrecision // before the last partition, see keepPrecision, see restore
	lastPass         loopPerPass   // of the last pass whose partition was kept
	fullPeelCost     uint64        // to peel all trips, estimated from a partition over its budget
	tried            uint16        // bits of partition*, with this budget
	partitioned      bool          // the last partition was for this loop
	peeledJoined     bool          // at the start of a peeled trip, against the join rule
	changed          bool
	suspectBit       uint64 // in verifierState.suspectLoops
	// they move with the trip index (no equations: never set)
	linearXregs, nonlinearXregs xmask
	// sorted constants of the loop, the largest and the smallest constant
	// that an insn adds (bpf_loop_collect_thresholds)
	thresholds       []int64
	maxStep, minStep int32
	// ivThresholds are where an iv can stop, see eqjoin.go (iv_thresholds).
	ivThresholds []ivThreshold
	// steps is bpf_loop.steps (findSteps); noFirstTripsGuess: a state had no
	// trip count, steps can be wrong.
	steps             *loopSteps
	noFirstTripsGuess bool

	leftoverEpoch uint32
	exitTrip      uint64
	// The path-sensitive run: a loop that it found infinite (it gets may_goto),
	// at the start of the last run, and if that was a guess.
	infinite, wasInfinite, infiniteIsGuess bool
	// guarded: states take the edges of may_goto (the loop had no trip count
	// in a pass).
	guarded  bool
	thisPass loopPerPass
}

// loopAtIndex is bpf_loop_at_index: the innermost loop that insn idx is in
// (its header), or -1.
func (e *env) loopAtIndex(idx int) int {
	if e.loops[idx] != nil {
		return idx
	}
	return e.loopHeader[idx]
}

// isNestedLoop is bpf_is_nested_loop.
func (e *env) isNestedLoop(innerHeader, outerHeader int) bool {
	for idx := innerHeader; idx >= 0; idx = e.loopHeader[idx] {
		e.addCost(1, costScan)
		if e.loopHeader[idx] == outerHeader {
			return true
		}
	}
	return false
}

// insnLeavesLoop is bpf_insn_leaves_loop: whether n is a conditional jump in
// the loop h itself that leaves h.
func (e *env) insnLeavesLoop(h, n int) bool {
	in := &e.raw[n]
	if e.loopAtIndex(n) != h {
		return false
	}
	class, op := in.Code&7, in.Code&0xf0
	if (class != ebpf.ClassJMP && class != ebpf.ClassJMP32) || op == ebpf.OpJA ||
		op == ebpf.OpCALL || op == ebpf.OpEXIT {
		return false
	}
	t := e.loopAtIndex(n + int(in.Offset) + 1)
	f := e.loopAtIndex(n + 1)
	return (t != h && !e.isNestedLoop(t, h)) || (f != h && !e.isNestedLoop(f, h))
}

// idomsIntersect is idoms_intersect.
func (e *env) idomsIntersect(a, b int) int {
	for a != b {
		for e.postorderNum[a] < e.postorderNum[b] {
			a = e.idoms[a]
			e.addCost(1, costScan)
		}
		for e.postorderNum[b] < e.postorderNum[a] {
			b = e.idoms[b]
			e.addCost(1, costScan)
		}
	}
	return a
}

// idomNode is struct idom_node. The nodes are in the order of a depth-first
// walk, node 0 is none.
type idomNode struct {
	insn   uint32
	parent uint32 // in the walk
	semi   uint32 // semidominator
	idom   uint32
	up     uint32 // a parent, or a parent of it, once the node is done
	min    uint32 // the node with the lowest semi on the way to up
	bucket uint32 // list of the nodes whose semi this node is
	next   uint32 // in that list; before that the next successor for the walk
}

// idomEval is idom_eval: the node with the lowest semi on the way up from
// node id. Makes the way short.
func idomEval(nodes []idomNode, path []uint32, id uint32) uint32 {
	cnt := 0
	cur := id
	for ; nodes[nodes[cur].up].up != 0; cur = nodes[cur].up {
		path[cnt] = cur
		cnt++
	}
	for cnt > 0 {
		cnt--
		node := &nodes[path[cnt]]
		up := &nodes[node.up]
		if nodes[up.min].semi < nodes[node.min].semi {
			node.min = up.min
		}
		node.up = up.up
	}
	return nodes[id].min
}

// computeIdoms is bpf_compute_idoms: the immediate dominators of the insns
// (Lengauer and Tarjan), -1 for the entry.
func (e *env) computeIdoms() {
	n := len(e.raw)
	preds := make([][]int, n)
	for i := 0; i < n; i++ {
		for _, s := range e.insnSuccessors(i) {
			preds[s] = append(preds[s], i)
		}
		if isLdimm64(&e.raw[i]) {
			i++
		}
	}
	e.idoms = make([]int, n)
	for i := range e.idoms {
		e.idoms[i] = -1
	}
	nodes := make([]idomNode, n+1)
	num := make([]uint32, n) // insn -> node
	path := make([]uint32, n)
	var cnt, cur uint32

	// The depth-first walk from the entry of the function.
	insn := 0
	for {
		if num[insn] == 0 {
			cnt++
			num[insn] = cnt
			nodes[cnt] = idomNode{insn: uint32(insn), parent: cur, semi: cnt, min: cnt}
			cur = cnt
		}
		// Go back to a node that has a successor left.
		var succ []int
		for ; cur != 0; cur = nodes[cur].parent {
			succ = e.insnSuccessors(int(nodes[cur].insn))
			if int(nodes[cur].next) < len(succ) {
				break
			}
		}
		if cur == 0 {
			break
		}
		insn = succ[nodes[cur].next]
		nodes[cur].next++
	}

	for id := cnt; id != 0; id-- {
		node := &nodes[id]
		if node.parent == 0 {
			continue
		}
		for _, p := range preds[node.insn] {
			if num[p] == 0 {
				continue
			}
			best := idomEval(nodes, path, num[p])
			node.semi = min(node.semi, nodes[best].semi)
		}
		node.next = nodes[node.semi].bucket
		nodes[node.semi].bucket = id
		node.up = node.parent
		for c := nodes[node.parent].bucket; c != 0; c = nodes[c].next {
			best := idomEval(nodes, path, c)
			if nodes[best].semi < nodes[c].semi {
				nodes[c].idom = best
			} else {
				nodes[c].idom = node.parent
			}
		}
		nodes[node.parent].bucket = 0
	}

	for id := uint32(1); id <= cnt; id++ {
		node := &nodes[id]
		if node.parent == 0 {
			continue
		}
		if node.idom != node.semi {
			node.idom = nodes[node.idom].idom
		}
		e.idoms[node.insn] = int(nodes[node.idom].insn)
	}
}

// dfsState is struct dfs_state.
type dfsState struct {
	traversed bool
	nextSucc  int
}

type loopsDFS struct {
	state  []dfsState
	dfsPos []int
	stack  []int
}

func (e *env) markIrreducible(h int) { e.loops[h].irreducible = true }

// addBackedge is add_backedge.
func (e *env) addBackedge(from, h int) {
	l := e.loops[h]
	if len(l.backedges) == maxBackedges {
		l.overflow = true
		return
	}
	l.backedges = append(l.backedges, backedge{from: from})
}

// markAsHeader is mark_as_header.
func (e *env) markAsHeader(h int) {
	if e.loops[h] == nil {
		e.loops[h] = &loop{header: h, exitTo: -1}
		e.mem += sizeofLoop
	}
}

// assignHeader is assign_header.
func (e *env) assignHeader(dfs *loopsDFS, n, h int) {
	e.markAsHeader(h)
	// Don't encode self-loops, otherwise can't reflect loops nesting structure.
	if n == h {
		return
	}
	// Make sure that loop headers up the chain are sorted by dfs_pos.
	for e.loopHeader[n] != -1 {
		e.addCost(1, costScan)
		nh := e.loopHeader[n]
		if nh == h {
			return
		}
		if dfs.dfsPos[nh] < dfs.dfsPos[h] {
			e.loopHeader[n] = h
			n = h
			h = nh
		} else {
			n = nh
		}
	}
	e.loopHeader[n] = h
}

// checkLoopDepth is check_loop_depth.
func (e *env) checkLoopDepth(idx int) error {
	depth := 0
	for h := e.loopAtIndex(idx); h >= 0; h = e.loopHeader[h] {
		depth++
		if depth <= loopStackSize {
			continue
		}
		e.log.printf("Too many nested loops at %d\n", idx)
		return linuxerr.E2BIG
	}
	return nil
}

// findLatch is find_latch.
func (e *env) findLatch(h, n int) int {
	if e.loopAtIndex(n) != h || e.idomsIntersect(n, h) != h {
		return -1
	}
	for n >= 0 && !e.insnLeavesLoop(h, n) {
		e.addCost(1, costScan)
		if n == h {
			n = -1
		} else {
			n = e.idoms[n]
		}
	}
	return n
}

// computeLoopsInSubprog is compute_loops_in_subprog: "A New Algorithm for
// Identifying Loops in Decompilation" by Wei et al, made non-recursive.
func (e *env) computeLoopsInSubprog(dfs *loopsDFS, start int) error {
	state, dfsPos, stack := dfs.state, dfs.dfsPos, dfs.stack
	stack[0] = start
	state[start].traversed = true
	state[start].nextSucc = 0
	dfsPos[start] = 1
	stackSz := 1
	for stackSz > 0 {
		if err := e.addCostAndCheck(1, costXreg); err != nil {
			return err
		}
		cur := stack[stackSz-1]
		succ := e.insnSuccessors(cur)
		if state[cur].nextSucc == len(succ) {
			dfsPos[cur] = 0
			stackSz--
			continue
		}
		s := succ[state[cur].nextSucc]
		if !state[s].traversed {
			// Case A: start -> ... -> cur -> s [unexplored].
			state[s].traversed = true
			state[s].nextSucc = 0
			stack[stackSz] = s
			dfsPos[s] = stackSz + 1
			stackSz++
			continue
		}
		// A nest only grows. The cases below walk up the nests of both insns.
		if err := e.checkLoopDepth(cur); err != nil {
			return err
		}
		if err := e.checkLoopDepth(s); err != nil {
			return err
		}
		// s is fully explored at this point.
		switch {
		case dfsPos[s] != 0:
			// Case B: s is in the current DFS path.
			e.assignHeader(dfs, cur, s)
			e.addBackedge(cur, s)
		case e.loopHeader[s] == -1:
			// Case C: s is explored, not in the current DFS path, and not a
			// part of any loop.
		case dfsPos[e.loopHeader[s]] != 0:
			// Case D: s is explored, not in current DFS path, but its
			// innermost loop header is.
			e.assignHeader(dfs, cur, e.loopHeader[s])
		default:
			// Case E: s is explored, not in current DFS path, its innermost
			// loop header is not in current DFS path, hence s is another
			// entry into the same loop.
			h := e.loopHeader[s]
			e.markIrreducible(h)
			for e.loopHeader[h] != -1 {
				h = e.loopHeader[h]
				if dfsPos[h] != 0 {
					e.assignHeader(dfs, cur, h)
					break
				}
				e.markIrreducible(h)
			}
		}
		state[cur].nextSucc++
	}
	return nil
}

// computeLoops is bpf_compute_loops: the loops of the CFG, their back edges,
// latches and first exits.
func (e *env) computeLoops() error {
	n := len(e.raw)
	e.loops = make([]*loop, n)
	e.loopHeader = make([]int, n)
	for i := range e.loopHeader {
		e.loopHeader[i] = -1
	}
	dfs := &loopsDFS{state: make([]dfsState, n), dfsPos: make([]int, n), stack: make([]int, n)}
	if err := e.computeLoopsInSubprog(dfs, 0); err != nil {
		return err
	}
	for i := 0; i < n; i++ {
		if err := e.checkLoopDepth(i); err != nil {
			return err
		}
	}
	for i := 0; i < n; i++ {
		l := e.loops[i]
		if l == nil {
			continue
		}
		for j := range l.backedges {
			if err := e.checkLimits(); err != nil {
				return err
			}
			l.backedges[j].latch = e.findLatch(i, l.backedges[j].from)
		}
	}
	// Find exits.
	for i := 0; i < n; i++ {
		iloop := e.loopHeader[i]
		if e.loops[i] != nil {
			iloop = i
		}
		if iloop < 0 {
			continue
		}
		if err := e.checkLimits(); err != nil {
			return err
		}
		for _, s := range e.insnSuccessors(i) {
			sloop := e.loopAtIndex(s)
			for t := iloop; t >= 0 && t != sloop && !e.isNestedLoop(sloop, t); t = e.loopHeader[t] {
				if e.loops[t].exitTo < 0 {
					e.loops[t].exitTo = s
				}
			}
		}
		if isLdimm64(&e.raw[i]) {
			i++
		}
	}
	// nr_insns of bpf_flow_place_guards.
	for i := 0; i < n; i++ {
		for h := e.loopAtIndex(i); h >= 0; h = e.loopHeader[h] {
			e.loops[h].nrInsns++
		}
	}
	if e.log.level&logLevel2 != 0 {
		for i := 0; i < n; i++ {
			l := e.loops[i]
			if l == nil {
				continue
			}
			e.log.printf("loop at %d", i)
			if e.loopHeader[i] >= 0 {
				e.log.printf(", nested in %d", e.loopHeader[i])
			}
			if l.irreducible {
				e.log.printf(", irreducible")
			}
			e.log.printf("\n")
			for _, b := range l.backedges {
				e.log.printf("  backedge from %d", b.from)
				if b.latch >= 0 {
					e.log.printf(", latch at %d", b.latch)
				}
				e.log.printf("\n")
			}
			if l.exitTo >= 0 {
				e.log.printf("  first exit to %d\n", l.exitTo)
			}
		}
	}
	return nil
}

// flowComputeOrder is flow_compute_order: reverse post order is a
// topological order of the graph without back edges, but it may put what
// follows a loop between the insns of the loop. Keep the insns of a loop
// together, the head first: in the list of its parent the loop takes the place
// of the insn of it that comes first.
func (e *env) flowComputeOrder(f *flow) {
	n := len(e.raw)
	// Lists of members are indexed by loop head, n is the function.
	next := make([]int, n)
	head := make([]int, n+1)
	tail := make([]int, n+1)
	stack := make([]int, n+1)
	linked := make([]bool, n)
	for i := range head {
		head[i], tail[i] = -1, -1
	}
	for i := len(e.postorder) - 1; i >= 0; i-- {
		insn := e.postorder[i]
		// insn, then the heads of the loops around it that are not in a list
		// yet.
		depth := 0
		for h := insn; h >= 0 && !linked[h]; h = e.loopHeader[h] {
			stack[depth] = h
			depth++
		}
		for depth > 0 {
			depth--
			h := stack[depth]
			top := n
			if e.loopHeader[h] >= 0 {
				top = e.loopHeader[h]
			}
			linked[h] = true
			next[h] = -1
			if tail[top] < 0 {
				head[top] = h
			} else {
				next[tail[top]] = h
			}
			tail[top] = h
		}
	}
	for i := range f.pos {
		f.pos[i], f.insnAfter[i] = -1, -1
	}
	pos, prev, depth := 0, -1, 0
	for insn := head[n]; insn >= 0 || depth > 0; {
		if insn < 0 {
			depth--
			insn = next[stack[depth]]
			continue
		}
		f.pos[insn] = pos
		pos++
		if prev >= 0 {
			f.insnAfter[prev] = insn
		}
		prev = insn
		if e.loops[insn] != nil && head[insn] >= 0 {
			stack[depth] = insn
			depth++
			insn = head[insn]
		} else {
			insn = next[insn]
		}
	}
}
