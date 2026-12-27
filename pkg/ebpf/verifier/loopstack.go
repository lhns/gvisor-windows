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

// The loop stack of a state: the loop code of kernel/bpf/verifier.c at Linux
// a79543c1 (held_cnt, push_loop, try_peel_trip, leave_peeled_trips,
// loop_stack_push, loop_stack_pop, check_held_in_leftover, next_trip,
// bpf_flow_start_leftover, bpf_flow_loop_enter) and bpf_equations_next_trip of
// equation.c (the trip index).
//
// Cut from the source: the loops of callbacks and of recursion, the
// path-sensitive run (failing_path_trip, fast_forward_trips: stage 4), and
// the may_goto sites (check_loop_guard and its landing pads: the loop that
// needs a guard is recorded in Result.Guarded, nothing is rewritten).
// bpf_same_insns_unproven is false until an error gives the pass its unproven
// insns, so the first error of check_held_in_leftover is final.

import (
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// heldCnt is held_cnt: references, no locks here.
func heldCnt(st *verifierState) uint32 { return uint32(len(st.refs)) }

// pushLoop is push_loop: the current state enters l in frame f, in trip 0.
func (e *env) pushLoop(f *funcState, l *loop) *loopStackEntry {
	e.loopEntryCnt++
	f.loopStack = append(f.loopStack, loopStackEntry{
		loop:          l,
		heldCnt:       heldCnt(e.curState),
		entryID:       e.loopEntryCnt,
		peeled:        true,
		exitThreshold: ^uint64(0),
	})
	en := &f.loopStack[len(f.loopStack)-1]
	scalarSetConst(&en.tripIndex, 0)
	return en
}

// tryPeelTrip is try_peel_trip. bpf_loop_partition_is_active is true while
// the cost of the loop is within its budget, which is 0 before the first
// error: the loop peels the trips below peel_cnt and max_peel_cnt, and pass 0
// has none.
func tryPeelTrip(en *loopStackEntry) bool {
	l := en.loop
	if en.trip >= l.peelCnt && en.trip >= l.maxPeelCnt {
		return false
	}
	l.thisPass.peeledCnt = max(l.thisPass.peeledCnt, en.trip+1)
	return true
}

// leavePeeledTrips is leave_peeled_trips: the loop of en starts its leftover.
// Nothing grew in it so far.
func (e *env) leavePeeledTrips(en *loopStackEntry) {
	en.peeled = false
	en.loop.thisPass.hasLeftover = true
	en.loop.leftoverEpoch++
	en.tripIndex.grewOnce, en.tripWidened = false, false
	forEachReg(e.curState, func(r *regState) { r.grewOnce = false })
}

// loopStackPush is loop_stack_push: push the loop entered at insn_idx onto the
// stack. Usually this adds a single entry on top of its enclosing loop. An
// edge may enter an inner loop directly, bypassing the header of its
// enclosing loop; that makes the enclosing loop irreducible, its header is
// missing from the stack, and both are pushed. compute_loops checked how deep
// loops nest.
func (e *env) loopStackPush() (pushed bool, err error) {
	f := e.curState.curFunc()
	top := f.topLoop()
	var missing []int
	for h := e.loopAtIndex(e.insnIdx); h >= 0 && !(top != nil && top.loop == e.loops[h]); h = e.loopHeader[h] {
		missing = append(missing, h)
	}
	for i := len(missing) - 1; i >= 0; i-- {
		h := missing[i]
		// Wherever it is entered: a loop can have more than one entry.
		if e.loops[h].exitTo < 0 {
			e.log.printf("loop at insn %d never exits\n", h)
			return false, linuxerr.EINVAL
		}
		pushed = true
		top = e.pushLoop(f, e.loops[h])
		if e.log.level&logLevel2 != 0 {
			e.log.printf("entering loop %d\n", h)
		}
		if h != e.insnIdx && !tryPeelTrip(top) {
			e.leavePeeledTrips(top)
		}
	}
	return pushed, nil
}

// loopStackPop is loop_stack_pop: an exit from a loop can cross several
// nested loops. The stack is cut to the loop that is common to the insn and
// the top of the stack, or emptied.
func (e *env) loopStackPop() {
	f := e.curState.curFunc()
	cnt := len(f.loopStack)
	newCnt := 0
search:
	for h := e.loopAtIndex(e.insnIdx); h >= 0; h = e.loopHeader[h] {
		for i := cnt - 1; i >= 0; i-- {
			if f.loopStack[i].loop == e.loops[h] {
				newCnt = i + 1
				break search
			}
		}
	}
	if e.log.level&logLevel2 != 0 {
		for i := cnt - 1; i >= newCnt; i-- {
			e.log.printf("exiting loop %d\n", f.loopStack[i].loop.header)
		}
	}
	f.loopStack = f.loopStack[:newCnt]
}

// xregHasID is xreg_has_id.
func xregHasID(st *verifierState, id uint32) bool {
	has := false
	forEachReg(st, func(r *regState) { has = has || r.id == id || r.parentID == id })
	return has
}

// checkHeldInLeftover is check_held_in_leftover. The current state went around
// a loop. If it holds more than the states at the header, none of them
// subsumes it, and it has no join. It goes around again:
//
//	bpf_for(i, 0, n) { if (prev) release(prev); prev = cur; cur = acquire(); }
//
// The number of xregs limits the references: a reference that is in no xreg is
// a leak. The number of peeled trips limits the rest. Returns 1 if it ends
// here.
func (e *env) checkHeldInLeftover(en *loopStackEntry) (int, error) {
	st := e.curState
	held := heldCnt(st)
	leak := false
	if en.peeled || held <= en.heldCnt {
		return 0, nil
	}
	// The callers have xregs for the first ones (entry_refs is 0 for the main
	// program, and no reference here is a ctx argument).
	for i := 0; i < len(st.refs) && !leak; i++ {
		e.addCost(uint64(xregCount(st)), costScan)
		leak = !xregHasID(st, uint32(st.refs[i].id))
		held--
	}
	if !leak && held <= en.heldCnt+en.loop.thisPass.peeledCnt {
		return 0, nil
	}
	if st.speculative {
		return 0, linuxerr.EINVAL
	}
	e.log.printf("loop at insn %d acquires more than it releases\n", en.loop.header)
	// bpf_same_insns_unproven: true until a pass has unproven insns.
	return 0, linuxerr.EINVAL
}

// equationsNextTrip is bpf_equations_next_trip without the equations: the
// state came back to the header of the loop at depth. A trip count or may_goto
// ends the loop long before the trip index gets to 2^63.
func equationsNextTrip(st *verifierState, depth int) {
	ti := &st.curFunc().loopStack[depth].tripIndex
	scalarAddConst(ti, 1)
	ti.r64 = cnum64Intersect(ti.r64, cnum64FromURange(0, 1<<63-1))
	scalarBoundsSync(ti)
}

// infeasibleStateEnds is infeasible_state_ends: the cpu can speculate past the
// jump that the equations decide. The removal of dead code can delete an edge
// only from a conditional jump.
func (e *env) infeasibleStateEnds() bool {
	from := e.curState.lastInsnIdx
	if !e.curState.infeasible || !e.bypassSpecV1 || from < 0 {
		return false
	}
	in := &e.raw[from]
	class, op := in.Code&7, in.Code&0xf0
	return (class == ebpf.ClassJMP || class == ebpf.ClassJMP32) &&
		op != ebpf.OpJA && op != ebpf.OpCALL && op != ebpf.OpEXIT
}

// nextTrip is next_trip: the current state came back to the header of the loop
// of en. Returns 1 if it ends here.
func (e *env) nextTrip(en *loopStackEntry, startsLeftover *bool) (int, error) {
	en.trip++
	equationsNextTrip(e.curState, len(e.curState.curFunc().loopStack)-1)
	// No run makes 2^63 trips. The header is not dead code: a trip started
	// there.
	if e.infeasibleStateEnds() || (e.bypassSpecV1 && en.tripIndex.r64.isEmpty()) {
		return 1, nil
	}
	if !en.peeled {
		return e.checkHeldInLeftover(en)
	}
	*startsLeftover = !e.flowTripIsNew(en) || !tryPeelTrip(en)
	if *startsLeftover {
		e.loopEntryCnt++
		en.entryID = e.loopEntryCnt
	}
	return 0, nil
}

// flowStartLeftover is bpf_flow_start_leftover: the current state is at the
// header of a loop and starts its leftover.
func (e *env) flowStartLeftover() {
	e.leavePeeledTrips(e.curState.curFunc().topLoop())
}

// flowLoopEnter is bpf_flow_loop_enter: the current state gets to e.insnIdx.
// Leave the loops that the insn is not in. Enter the loops that it is in.
// Returns ends if the state ends here. backedge is the loop whose header the
// state came back to; startsLeftover: see flowStartLeftover.
func (e *env) flowLoopEnter() (backedge *loop, startsLeftover, ends bool, err error) {
	if e.infeasibleStateEnds() {
		return nil, false, true, nil
	}
	f := e.curState.curFunc()
	e.loopStackPop()
	if e.infeasibleStateEnds() {
		return nil, false, true, nil
	}
	pushed, err := e.loopStackPush()
	if err != nil {
		return nil, false, false, err
	}
	top := f.topLoop()
	if top == nil || top.loop != e.loops[e.insnIdx] {
		return nil, false, false, nil
	}
	if pushed {
		startsLeftover = !tryPeelTrip(top)
		return nil, startsLeftover, false, nil
	}
	n, err := e.nextTrip(top, &startsLeftover)
	return top.loop, startsLeftover, n == 1, err
}

// scalarAddConst is scalar_add_const (equation.c).
func scalarAddConst(dst *scalar, off uint64) {
	if off == 0 {
		return
	}
	var tmp scalar
	scalarSetConst(&tmp, off)
	scalarAdd(dst, dst, &tmp)
}
