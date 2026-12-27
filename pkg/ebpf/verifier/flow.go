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
// flow_add, flow_prune_or_join, flow_prune_peeled, bpf_flow_trip_is_new,
// flow_keep, flow_loop_is_left, flow_check_trip_counts, bpf_flow_next,
// bpf_check_limits, bpf_charge_state) and bpf_compute_predecessors of loops.c
// (the bb_end marks).
//
//	pending --next--> check basic block --> join point --subsumed--> prune
//	   ^                                        |
//	   +---------- new, or joined, or kept apart+
//
// Loops: the peeled trips are kept apart. The leftover stands for all later
// trips. A state that comes back to the header of the leftover is joined and
// widened (join.go). Pass 0 peels no trip (peel_cnt is set by the passes after
// the first error, stage 4); the peeled-trip code is the source's and is
// driven by loop.peelCnt.
//
// Cut from the source, because there is one function and no precision yet:
// instances, groups and calls (FLOW_FUNC_ENTRY/EXIT, bpf_flow_call,
// bpf_flow_exit, bpf_flow_return), path-sensitive runs, the hash and interval
// tree of flow_find (a per-insn list with bpf_same_join_key is the same set of
// candidates; the order in which candidates are visited does not change the
// states that result, the source sorts them by a random hash), the budget of
// the passes and of the partitions (stage 4).
//
// bpf_must_keep_apart is false in pass 0 (see mustKeepApart); the hash of
// flow_find keeps states with different live types apart (liveness.go).

import (
	"container/heap"
	"errors"
	"math"
	"math/bits"
	"sort"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// Costs and limits, include/linux/bpf_verifier.h.
const (
	costScan  = 1
	costCopy  = 4
	costXreg  = 16
	costInsn  = 128
	costState = 512
	maxCost   = uint64(1) << 33 // BPF_MAX_COST
	maxMem    = uint64(1) << 31 // BPF_MAX_MEM
	// What the passes can add to the tables: a loop keeps a state at each join
	// point.
	passMemBase    = uint64(256) << 20 // BPF_PASS_MEM_BASE
	passMemPerInsn = uint64(32) << 10  // BPF_PASS_MEM_PER_INSN
)

// The sizes of the C structures that env->mem counts, at a79543c1 on x86-64.
// The Go port has no layout: these are estimates (a struct bpf_reg_state is a
// scalar and the union, a struct bpf_func_state has 11 of them and its
// fields), so the memory limit is reached at about the same number of states
// as in the kernel, not at exactly the same.
const (
	sizeofAux       = 192 // struct bpf_insn_aux_data, per insn
	sizeofLoop      = 1024
	sizeofVerState  = 512 // struct bpf_verifier_state
	sizeofFuncState = 2048
	sizeofStackSlot = 144 // struct bpf_stack_state
	sizeofRef       = 32
	sizeofLoopEntry = 96
)

func (e *env) addCost(cnt uint64, weight uint64) { e.cost += cnt * weight }

// checkLimits is bpf_check_limits: the cost and the memory of the load.
func (e *env) checkLimits() error {
	if e.cost <= min(e.maxCost, e.passMaxCost) && e.mem <= e.maxMem && !e.overLimit {
		return nil
	}
	e.log.printf("BPF program is too complex: cost %d of %d, memory %d of %d\n",
		e.cost, min(e.maxCost, e.passMaxCost), e.mem, e.maxMem)
	e.overLimit = true
	return linuxerr.E2BIG
}

// stateBytes is the size that bpf_charge_state counts for a state.
func stateBytes(st *verifierState) uint64 {
	n := uint64(2*sizeofVerState + len(st.refs)*sizeofRef)
	for _, f := range st.frame {
		n += sizeofFuncState + uint64(len(f.stack))*sizeofStackSlot + uint64(len(f.loopStack))*sizeofLoopEntry
	}
	n += equationsBytes(&st.equations)
	return n
}

// chargeState is bpf_charge_state: st is new or has grown.
func (e *env) chargeState(st *verifierState) {
	b := stateBytes(st)
	e.mem = e.mem + b - st.bytes
	st.bytes = b
}

// uncharge is what bpf_free_verifier_state does to env->mem.
func (e *env) uncharge(st *verifierState) {
	e.mem -= st.bytes
	st.bytes = 0
}

// refineHeaderEquations: the state at the header stays as it was widened, else
// the sequence possibly never ends.
func (e *env) refineHeaderEquations() {
	if e.curState.equations.needsRefine {
		e.equationsRefineAll(e.curState)
	}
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
	// The frame and loop of the innermost loop that keeps the state, see
	// flowKeep.
	keptFrameno, keptDepth int
	// A path-sensitive run goes depth first to the state that is nearer to
	// an unproven insn (flow_set_pending): priority, and no order of insns.
	priority uint64
	psOrder  bool
	// fromApart: it comes from a state that was not alone (live_types_over).
	fromApart bool
	// logPos is the end of the log when the state was made.
	logPos int
}

type flowKind int

const (
	flowAt       flowKind = iota // before the insn
	flowAgain                    // the same, it meets no state
	flowLeftover                 // about to start the leftover of the loop
	flowPeeled                   // started an earlier peeled trip, see flowPrunePeeled
)

// cmpTrips is flow_cmp_trips: a peeled trip is complete before the next one
// starts. The leftover is last.
func cmpTrips(fa, fb *funcState) int {
	for i := 0; i < len(fa.loopStack) && i < len(fb.loopStack); i++ {
		ea, eb := &fa.loopStack[i], &fb.loopStack[i]
		if ea.loop != eb.loop {
			break
		}
		ta, tb := ^uint32(0), ^uint32(0)
		if ea.peeled {
			ta = ea.trip
		}
		if eb.peeled {
			tb = eb.trip
		}
		if ta != tb {
			if ta < tb {
				return -1
			}
			return 1
		}
	}
	return 0
}

// flowLess is flow_less. The order of pending states: the trip, then the
// position in the order of the insns (one function: the first frame); a
// speculative state goes after the others (there is none in a privileged
// load), then by creation.
func flowLess(a, b *flowState) bool {
	if a.priority != b.priority {
		return a.priority < b.priority
	}
	if a.psOrder {
		if a.st.speculative != b.st.speculative {
			return b.st.speculative
		}
		return a.seq < b.seq
	}
	if cmp := cmpTrips(a.st.frame[0], b.st.frame[0]); cmp != 0 {
		return cmp < 0
	}
	if a.pos != b.pos {
		return a.pos < b.pos
	}
	if a.st.speculative != b.st.speculative {
		return b.st.speculative
	}
	return a.seq < b.seq
}

// pendingQueue orders pending states by flowLess.
type pendingQueue []*flowState

func (q pendingQueue) Len() int           { return len(q) }
func (q pendingQueue) Less(i, j int) bool { return flowLess(q[i], q[j]) }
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
	insnAfter  []int  // the next insn in the order, or -1
	bbStarts   []bool // insn starts a basic block
	joinPoints []bool // more than one edge leads to the insn

	// Of the check.
	tree       map[int][]*flowState // state_tree, by insn
	nrStates   []uint32             // per insn
	pending    pendingQueue
	done       []*flowState // instance->done: states kept while the states are in their loop
	seq        uint32
	liveStates uint32

	// live_types_over: the cost of the states that were not alone.
	lastIsApart bool
	apartCost   uint64
	chargedCost uint64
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
		insnAfter:  make([]int, n),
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
		// A loop header is a join point.
		if e.loops[i] != nil {
			f.joinPoints[i] = true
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
	e.flowComputeOrder(f)
}

// newFlowState is flow_new_state.
func (e *env) newFlowState(prevInsnIdx int) *flowState {
	f := e.flow
	f.seq++
	s := &flowState{seq: f.seq, prevInsnIdx: prevInsnIdx, fromApart: f.lastIsApart, logPos: len(e.log.buf)}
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
	for i, t := range f.done {
		if t == s {
			f.done = append(f.done[:i:i], f.done[i+1:]...)
			break
		}
	}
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
func (e *env) freeState(s *flowState) {
	f := e.flow
	f.unlink(s)
	e.uncharge(s.st)
	f.liveStates--
}

// insert is flow_insert: after the join key was compared.
func (e *env) insert(s *flowState) {
	f := e.flow
	insn := s.st.insnIdx
	e.chargeState(s.st)
	f.tree[insn] = append(f.tree[insn], s)
	s.inTree = true
	f.nrStates[insn]++
	if f.nrStates[insn] > e.maxStatesPerInsn {
		e.maxStatesPerInsn = f.nrStates[insn]
	}
}

// link is flow_link: flow_insert and flow_set_pending.
func (e *env) link(s *flowState) {
	f := e.flow
	e.insert(s)
	s.pos = f.pos[s.st.insnIdx]
	if e.pathSensitive {
		s.psOrder = true
		low := uint64(e.failingPathHops(s.st))
		if e.fp.fallthroughFirst {
			low = uint64(b2i(s.st.insnIdx != s.prevInsnIdx+1))
		}
		s.priority = uint64(^e.insnProcessed)<<32 | low
	}
	s.pending = true
	heap.Push(&f.pending, s)
}

// sameJoinKeyStates is flow_same_join_key.
func (e *env) sameJoinKeyStates(t, s *flowState) bool {
	e.addCost(uint64(xregCount(t.st)+len(t.st.refs)), costCopy)
	return t.kind == s.kind && t.st.insnIdx == s.st.insnIdx && sameJoinKey(t.st, s.st) &&
		!e.liveTypesApart(t.st, s.st) && e.apartXregsEqual(t.st, s.st, s.kind == flowPeeled)
}

// flowLoopEntry is flow_loop_entry: the entry of l in the top frame of st.
func flowLoopEntry(st *verifierState, l *loop) *loopStackEntry {
	f := st.curFunc()
	i := len(f.loopStack)
	for {
		i--
		if f.loopStack[i].loop == l {
			return &f.loopStack[i]
		}
	}
}

// flowSameEntry is flow_same_entry: s came around loop and arrives at t. Does
// s come from t?
//
//	ret = 0; if (...) { denied++; ret = -EPERM; }
//	bpf_for(i, 0, n) { ... } return ret;
//
// Two states enter the loop. What comes around with 0 is for the state with
// 0. Next to -EPERM it looks like a number that grew.
func flowSameEntry(l *loop, t, s *flowState) bool {
	return flowLoopEntry(t.st, l).entryID == flowLoopEntry(s.st, l).entryID
}

// flowCheckTripCounts is flow_check_trip_counts: t subsumes s. The caller
// prunes s, t continues for it. If s made more trips it can come from t:
//
//	t --> ... --> header --> ... --> s
//	^                                |
//	`----------- subsumes -----------'
//
// A back edge adds a trip and a join has the larger number. So each cycle of
// states has such an edge for the outermost loop that it goes around. All
// pruned states come here.
//
// The loop ends if the trip index k of s is small each time. That is the trip
// count: a loop that can run longer than that gets may_goto. Without
// equations (stage 4) no trip index is small, so every loop gets it.
func (e *env) flowCheckTripCounts(t, s *flowState) {
	for fr := uint32(0); fr <= s.st.curframe && !s.st.speculative; fr++ {
		for i := range s.st.frame[fr].loopStack {
			en := &s.st.frame[fr].loopStack[i]
			if en.loop.rtBounded || en.trip <= t.st.frame[fr].loopStack[i].trip {
				continue
			}
			maxTrip := en.tripIndex.r64.umax()
			if !en.peeled && maxTrip <= maxTrips && e.allowUninitStack {
				// With may_goto k can start again, see tripIndexSafe.
				if e.log.level&logLevel2 != 0 && !en.loop.thisPass.needsGuard {
					e.log.printf("loop at %d has trip count %d\n", en.loop.header, maxTrip+1)
				}
				en.loop.thisPass.tripBound = max(en.loop.thisPass.tripBound, maxTrip+1)
				continue
			}
			e.flowNeedsGuard(en.loop)
		}
	}
}

// flowNeedsGuard is bpf_flow_needs_guard: a state goes around the loop
// without a trip count, so the loop gets may_goto. At run time may_goto is
// there for all states. The guard is not placed here: see Result.Guarded.
func (e *env) flowNeedsGuard(l *loop) {
	if l.rtBounded {
		return
	}
	if !l.thisPass.needsGuard && e.log.level&logLevel2 != 0 {
		e.log.printf("loop at %d has no trip count\n", l.header)
	}
	l.thisPass.needsGuard, l.guarded = true, true
}

// flowIsStale is flow_is_stale: t is from an earlier walk over a leftover. The
// header state of s subsumes that of t.
func flowIsStale(t, s *flowState) bool {
	for fr := uint32(0); !t.pending && fr <= s.st.curframe; fr++ {
		a, b := t.st.frame[fr].loopStack, s.st.frame[fr].loopStack
		for i := range b {
			if a[i].entryID == b[i].entryID && a[i].trip < b[i].trip {
				return true
			}
		}
	}
	return false
}

// pruneOrJoin is flow_prune_or_join. All states arrive here. s is
//   - pruned, if a state subsumes it,
//   - joined with a state, unless the join rule keeps them apart,
//   - pending otherwise.
//
// l: s came around it, or enters its leftover (enters).
func (e *env) pruneOrJoin(s *flowState, l *loop, enters bool) error {
	f := e.flow
	insnIdx, prev := s.st.insnIdx, s.prevInsnIdx
	log := e.log.level&logLevel2 != 0 && s.kind == flowAt
	joined, widened := false, false
	var err error
again:
	if err == nil {
		err = e.checkLimits()
	}
	if err != nil {
		e.freeState(s)
		return err
	}
	for _, t := range append([]*flowState(nil), f.tree[insnIdx]...) {
		if !t.inTree || !e.sameJoinKeyStates(t, s) {
			continue
		}
		leftoverLoop := l
		var en *loopStackEntry
		if leftoverLoop != nil {
			en = flowLoopEntry(s.st, leftoverLoop)
		}
		kind := joinPointPlain
		if en != nil && flowSameEntry(leftoverLoop, t, s) {
			kind = joinPointHeader
		}
		if e.mustKeepApart(t.st, s.st, kind, en) {
			continue
		}
		if en != nil && en.peeled {
			leftoverLoop = nil
		}
		subsumed := e.stateSubsumes(t.st, s.st)
		if !subsumed && t.st.speculative != s.st.speculative {
			continue
		}
		if subsumed {
			if e.log.level&logLevel2 != 0 {
				e.log.printf("from %d to %d: pruned\n", prev, insnIdx)
			}
			e.flowCheckTripCounts(t, s)
			e.freeState(s)
			return nil
		}
		// What grows in a loop is widened, it is not replaced.
		if leftoverLoop == nil && e.stateSubsumes(s.st, t.st) {
			e.flowCheckTripCounts(s, t)
			// It goes on with the leftover that t started.
			if s.kind == flowLeftover {
				s.st.curFunc().topLoop().entryID = t.st.curFunc().topLoop().entryID
			}
			e.freeState(t)
			joined = true
			continue
		}
		if leftoverLoop == nil && s.kind == flowAt && flowIsStale(t, s) {
			e.freeState(t)
			continue
		}
		joined = true
		widened = leftoverLoop != nil
		// What enters did not grow in this loop.
		widen := !t.pending && !enters
		f.unlink(t)
		err = e.statesJoin(t.st, s.st, leftoverLoop, widen)
		s.st, t.st = t.st, s.st
		s.st.lastInsnIdx = prev
		e.freeState(t)
		// Another state can subsume the join, or have a join with it.
		goto again
	}

	// The state is printed when its turn comes. That says enough about a state
	// that is new, and about a state that goes on to the next insn.
	if prev >= 0 && insnIdx == prev+1+b2i(isLdimm64(&e.raw[prev])) && !widened {
		joined = false
	}
	if log && joined {
		what := "joined"
		if widened {
			what = "widened"
		}
		e.log.printf("from %d to %d: %s\n", prev, insnIdx, what)
	}
	if enters && !widened {
		// flow_find after a guess only recomputes the key of s: the tree here is a list.
		if _, err := e.guessFirstTrips(s.st, l); err != nil {
			e.freeState(s)
			return err
		}
	}
	e.link(s)
	return nil
}

// flowPrunePeeled is flow_prune_peeled: s starts a peeled trip of l. Does it
// repeat the state of an earlier trip? It is compared with trip 0, 1, 2, 4, 8,
// ... That finds any period. If s comes from that state, the verifier sees no
// end of the loop, so the loop needs may_goto. A state that has less than the
// earlier one can be on its way to the end of the loop:
//
//	for (i = 7; i >= 0; i--) { if (i >= n) continue; ... }
//
// It is pruned for the price of may_goto. So is a state of another entry. If
// that causes an error, the next pass sets no_peel_prune. Returns true if s
// is pruned.
func (e *env) flowPrunePeeled(s *flowState, l *loop) bool {
	en := flowLoopEntry(s.st, l)
	trip := en.trip
	pruned := false
	en.trip = 0
	s.kind = flowPeeled
	for _, t := range append([]*flowState(nil), e.flow.tree[s.st.insnIdx]...) {
		if !e.sameJoinKeyStates(t, s) || !e.stateSubsumes(t.st, s.st) {
			continue
		}
		if !l.rtBounded && !l.thisPass.needsGuard && !s.st.speculative &&
			(!flowSameEntry(l, t, s) || !e.stateSubsumes(s.st, t.st)) {
			if l.noPeelPrune {
				continue
			}
			l.thisPass.peelPruned = true
		}
		if e.log.level&logLevel2 != 0 {
			e.log.printf("from %d to %d: pruned\n", s.prevInsnIdx, s.st.insnIdx)
		}
		en.trip = trip
		e.flowCheckTripCounts(t, s)
		pruned = true
		break
	}
	s.kind = flowAt
	en.trip = trip
	return pruned
}

// flowTripIsNew is bpf_flow_trip_is_new: the current state starts a peeled
// trip. An earlier trip can have all that it has in the deps. Then more
// peeled trips cannot help, and the leftover starts. If the earlier trip
// subsumes the full state, the trip counts as new: flowPrunePeeled prunes it.
// bpf_values_grew_in_deps is false before the first error (no deps).
func (e *env) flowTripIsNew(en *loopStackEntry) bool {
	s := e.curFlow
	trip := en.trip
	isNew := true
	if en.loop.noPeelPrune {
		return true
	}
	en.trip = 0
	s.kind = flowPeeled
	for _, t := range append([]*flowState(nil), e.flow.tree[s.st.insnIdx]...) {
		if !e.sameJoinKeyStates(t, s) || e.valuesGrewInDeps(t.st, s.st) {
			continue
		}
		isNew = e.stateSubsumes(t.st, s.st)
		if isNew {
			break
		}
	}
	s.kind = flowAt
	en.trip = trip
	en.loop.thisPass.peelPruned = en.loop.thisPass.peelPruned || !isNew
	return isNew
}

// flowEdgeUnproven is bpf_flow_edge_unproven: st cannot take the edge to idx.
// Returns errPathEnds (the 1) if only its path ends. An error in a speculative
// state is no error. The edge is an unproven insn of st, and the pass goes on
// unless the error is not recoverable or the same insns are unproven again.
func (e *env) flowEdgeUnproven(st *verifierState, idx int, err error) error {
	if st.speculative {
		return errPathEnds
	}
	cur, curIdx := e.curState, e.insnIdx
	e.insnIdx = idx
	last := !errorIsRecoverable(err) || e.pathSensitive || e.sameInsnsUnproven()
	e.curState = st
	if !e.pathSensitive {
		e.noteError(err)
	}
	e.curState = cur
	if last {
		return err
	}
	e.insnIdx = curIdx
	return errPathEnds
}

// errPathEnds is the 1 of bpf_flow_edge_unproven: the path ends, no error.
var errPathEnds = errors.New("verifier: the path ends")

// flowAdd is flow_add. startsLeftover: the states of flowLeftover are
// joined, start the leftover.
func (e *env) flowAdd(s *flowState, startsLeftover bool) error {
	cur, curIdx, curFlow := e.curState, e.insnIdx, e.curFlow
	e.curState, e.insnIdx, e.curFlow = s.st, s.st.insnIdx, s
	s.kind = flowAt
	var (
		l              *loop
		leftover, ends bool
		err            error
	)
	if startsLeftover {
		e.flowStartLeftover()
	} else {
		l, leftover, ends, err = e.flowLoopEnter()
	}
	e.curState, e.insnIdx, e.curFlow = cur, curIdx, curFlow
	if err != nil {
		err = e.flowEdgeUnproven(s.st, s.st.insnIdx, err)
	}
	if err == nil && ends {
		err = errPathEnds
	}
	if err == nil && e.pathSensitive {
		if f := e.flow; f.joinPoints[s.st.insnIdx] && e.failingPathWasHere(s.st) {
			err = errPathEnds
		}
	} else if err == nil && l != nil && flowLoopEntry(s.st, l).peeled && e.flowPrunePeeled(s, l) {
		err = errPathEnds
	}
	if err != nil {
		e.freeState(s)
		if err == errPathEnds {
			return nil
		}
		return err
	}
	if e.pathSensitive {
		e.link(s)
		return nil
	}
	if leftover {
		s.kind = flowLeftover
	}
	if startsLeftover {
		l = e.loops[s.st.insnIdx]
	}
	return e.pruneOrJoin(s, l, startsLeftover)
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
	if e.pathSensitive && (st.infeasible || st.speculative || e.failingPathHops(st) == math.MaxUint32) {
		e.freeState(s)
		return nil
	}
	if err := e.cleanVerifierState(st); err != nil {
		e.freeState(s)
		return err
	}
	if again {
		s.kind = flowAgain
		e.link(s)
		return nil
	}
	return e.flowAdd(s, false)
}

// flowHeaderEntry is flow_header_entry: the loop that st came around or
// entered, if st is at a header.
func flowHeaderEntry(st *verifierState) *loopStackEntry {
	f := st.curFunc()
	var en *loopStackEntry
	i := len(f.loopStack)
	for i > 0 {
		i--
		if f.loopStack[i].loop.header != st.insnIdx || (en != nil && en.trip != 0) {
			break
		}
		en = &f.loopStack[i]
	}
	return en
}

// flowKeepPeeled is flow_keep_peeled: if more than one state starts a peeled
// trip, paths of other lengths can come to one state.
func (e *env) flowKeepPeeled(en *loopStackEntry) bool {
	more := en.loop.thisPass.lastPeeled == en.trip
	en.loop.thisPass.lastPeeled = en.trip
	if !more && !en.tripIsSaved() {
		return false
	}
	e.loopEntryCnt++
	en.entryID = e.loopEntryCnt
	return true
}

// flowKeep is flow_keep: s is the next pending state. Can a state with the
// same join_key arrive later?
//   - In the leftover of a loop: until the states leave the loop.
//   - At the start of a peeled trip: later trips are compared with it.
func (e *env) flowKeep(s *flowState) bool {
	st := s.st
	f := e.flow
	if !f.joinPoints[st.insnIdx] || e.pathSensitive || s.kind == flowAgain {
		return false
	}
	headerEntry := flowHeaderEntry(st)
	top := st.curFunc().topLoop()
	inLoop := false
	s.keptFrameno = -1
	for fr := 0; fr <= int(st.curframe); fr++ {
		fs := st.frame[fr]
		for i := range fs.loopStack {
			en := &fs.loopStack[i]
			if s.kind == flowLeftover && en == top {
				break
			}
			if en == headerEntry && en.peeled && s.kind == flowAt && e.flowKeepPeeled(en) {
				s.kind = flowPeeled
			}
			keep := !en.peeled || (en == headerEntry && s.kind == flowPeeled)
			if en.peeled || !inLoop {
				s.keptFrameno, s.keptDepth = fr, i
				inLoop = keep
			}
			if en == headerEntry && keep {
				break
			}
		}
	}
	if inLoop {
		f.done = append(f.done, s)
	}
	return inLoop
}

// flowInsertPeeled is flow_insert_peeled: later trips find s without the
// number of its trip.
func (e *env) flowInsertPeeled(s *flowState) {
	flowHeaderEntry(s.st).trip = 0
}

// flowLoopIsLeft is flow_loop_is_left: next is the next pending state. Did
// the states leave the loop that s is kept for?
func flowLoopIsLeft(s, next *flowState) bool {
	if !flowLess(s, next) {
		return false
	}
	if int(next.st.curframe) < s.keptFrameno {
		return true
	}
	for fr := 0; fr <= s.keptFrameno; fr++ {
		fs, fn := s.st.frame[fr], next.st.frame[fr]
		if fs.subprogno != fn.subprogno || fs.callsite != fn.callsite {
			return true
		}
		lim := len(fs.loopStack)
		if fr == s.keptFrameno {
			lim = s.keptDepth + 1
		}
		for i := 0; i < lim; i++ {
			es := &fs.loopStack[i]
			if i >= len(fn.loopStack) {
				return true
			}
			en := &fn.loopStack[i]
			if es.loop != en.loop {
				return true
			}
			if es.peeled && (!en.peeled || es.trip != en.trip) &&
				!(s.kind != flowAt && en.peeled && fr == s.keptFrameno && i == s.keptDepth) {
				return true
			}
		}
	}
	return false
}

// flowNext is bpf_flow_next: make the next pending state the current one.
// Returns errNoMorePending when nothing is pending.
func (e *env) flowNext() (prevInsnIdx int, err error) {
	f := e.flow
	for {
		if f.lastIsApart {
			f.apartCost += e.cost - f.chargedCost
		}
		// A state with the old hash would not meet the state that comes around
		// its loop: the tree here is a list and liveTypesApart is asked when
		// two states are compared, so there is no rehash to do.
		e.liveTypesGoOver(f.apartCost)
		f.chargedCost = e.cost
		if len(f.pending) == 0 {
			return 0, errNoMorePending
		}
		s := heap.Pop(&f.pending).(*flowState)
		s.pending = false
		// Is another state at this insn? In a loop the states go one by one,
		// and only the join points of a leftover keep them.
		if f.joinPoints[s.st.insnIdx] && !flowInPeeledTrip(s.st) {
			s.fromApart = false
		}
		f.lastIsApart = s.fromApart || f.nrStates[s.st.insnIdx] > 1
		// The states that were kept for a loop are not needed once the states
		// have left it.
		for len(f.done) > 0 {
			t := f.done[len(f.done)-1]
			if !flowLoopIsLeft(t, s) {
				break
			}
			e.freeState(t)
		}
		e.insnIdx = s.st.insnIdx
		prevInsnIdx = s.prevInsnIdx
		if e.pathSensitive {
			e.logPos = s.logPos
		}
		leftover := s.kind == flowLeftover
		switch {
		case !e.flowKeep(s):
			f.unlink(s)
			if !leftover {
				// The state leaves the flow: swap into env->cur_state.
				e.uncharge(s.st)
				e.curState = s.st
				f.liveStates--
				// All ids have names (renumberIDs at delivery).
				e.idGen = 0
				e.refineHeaderEquations()
				return prevInsnIdx, nil
			}
		case !leftover:
			// The copy goes on, the state stays for the later trips.
			e.curState = copyVerifierState(s.st)
			if s.kind != flowAt {
				e.flowInsertPeeled(s)
			}
			e.idGen = 0
			e.refineHeaderEquations()
			return prevInsnIdx, nil
		default:
			t := s
			s = e.newFlowState(t.prevInsnIdx)
			s.st = copyVerifierState(t.st)
		}
		// The leftover starts: the state is added again, and what stays in the
		// tree is its header state.
		if err := e.flowAdd(s, true); err != nil {
			return 0, err
		}
	}
}

// addCostAndCheck is bpf_add_cost_and_check.
func (e *env) addCostAndCheck(cnt, weight uint64) error {
	e.addCost(cnt, weight)
	return e.checkLimits()
}

// guardedLoops are the headers of the loops that need may_goto, ascending.
// runBound is an upper bound of the insns that a run of the accepted program
// executes, from the insns the verifier processed and the trip counts of its
// loops; math.MaxUint64 if a loop has no trip count (it gets may_goto).
func (e *env) runBound() uint64 {
	bound := uint64(e.insnProcessed)
	for _, l := range e.loops {
		switch {
		case l == nil:
		case l.guarded:
			return math.MaxUint64
		case l.thisPass.tripBound > 1:
			hi, lo := bits.Mul64(bound, l.thisPass.tripBound)
			if hi != 0 {
				return math.MaxUint64
			}
			bound = lo
		}
	}
	return bound
}

func (e *env) guardedLoops() []int {
	var hs []int
	for h, l := range e.loops {
		if l != nil && l.guarded {
			hs = append(hs, h)
		}
	}
	sort.Ints(hs)
	return hs
}

// flowInPeeledTrip is flow_in_peeled_trip.
func flowInPeeledTrip(st *verifierState) bool {
	for _, f := range st.frame {
		for i := range f.loopStack {
			if f.loopStack[i].peeled {
				return true
			}
		}
	}
	return false
}
