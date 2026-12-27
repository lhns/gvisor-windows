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

// The passes: do_check_all, check_pass, check_funcs, note_error,
// error_is_recoverable, skip_unproven_insn, reads_from_unproven,
// mark_from_unproven, call_writes_held, restart_log, cut_range and
// values_to_end of kernel/bpf/verifier.c at Linux a79543c1.
//
//	pass 0: join all numbers
//	  +-------> run a pass
//	  |             |
//	  |          error ? --- no ---> ACCEPT
//	  |             | yes
//	  |             v
//	  |        partition (precision.go)
//	  |             |
//	  +-- yes - is more kept apart ? --- no ---> REJECT
//
// A check that fails in a pass leaves its insn unproven; the pass goes on as
// if the insn were proven, to find the other unproven insns. Each pass starts
// from the same state (resetPass is restore_snapshot of the initial one).
//
// Cut from the source (4b, 4c): the pessimized insns and the good pass, the
// path-sensitive runs (find_failing_path: the log of the failing path), the
// hand-over of references of calls (hand_over_more, take_refs, try_more),
// pass_needs_restart (no may_goto, no pads), replay and offload.

import (
	"math"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// errorIsRecoverable is error_is_recoverable: a check failed, so the insn is
// unproven in this state. The program is not rejected: a later pass can prove
// the insn.
func errorIsRecoverable(err error) bool {
	return err == linuxerr.EPERM || err == linuxerr.EACCES || err == linuxerr.EINVAL
}

// isErrorOfState is is_error_of_state.
func (e *env) isErrorOfState(err error) bool {
	return err != linuxerr.ENOMEM && err != linuxerr.EINTR && !e.overLimit
}

var noState = &verifierState{}

// noteError is note_error: the pass has an error. The log ends with the first
// error.
func (e *env) noteError(err error) {
	if !e.isErrorOfState(err) {
		return
	}
	if e.err == nil {
		e.err = err
		e.errInsn = e.insnIdx
		e.log.level = 0
		e.passMaxCost = min(e.passMaxCost, e.passMaxCostOf())
	}
	st := e.curState
	if st == nil {
		st = noState
	}
	if !e.pathSensitive {
		e.noteUnprovenInsn(st, e.insnIdx)
	}
}

// readsFromUnproven is reads_from_unproven: does the insn read what an
// unproven insn made up? Then what it writes is made up too.
func (e *env) readsFromUnproven() bool {
	regs := e.curState.regs()
	for i := 0; e.err != nil && i < ebpf.RegFP; i++ {
		if e.useRegs[e.insnIdx]&(1<<i) != 0 && regs[i].fromUnproven {
			return true
		}
	}
	return false
}

// markFromUnproven is mark_from_unproven.
func (e *env) markFromUnproven(idx int, fromUnproven bool) {
	regs := e.curState.regs()
	// a fill has what was spilled
	if !fromUnproven && e.raw[idx].Code&7 == ebpf.ClassLDX {
		return
	}
	for i := 0; e.err != nil && i < ebpf.RegFP; i++ {
		if e.defRegs[idx]&(1<<i) != 0 {
			regs[i].fromUnproven = fromUnproven
		}
	}
}

// callWritesHeld is call_writes_held: the call releases a reference.
func (e *env) callWritesHeld(in *linux.EBPFInstruction) bool {
	if in.Registers>>4 != 0 {
		return false
	}
	fn := helpers.Lookup(in.Immediate, e.req.Type, e.req.ExpectedAttach)
	regs := e.curState.regs()
	for i := 0; fn != nil && i < numArgRegs; i++ {
		// nothing is held for a pointer that an unproven insn made up
		if regs[1+i].typ == scalarValue {
			continue
		}
		if fn.Args[i] == helpers.ArgPtrToRingbufMemRelease {
			return true
		}
	}
	return false
}

// skipUnprovenInsn is skip_unproven_insn: continue as if the insn were
// proven, to find the other unproven insns of the pass. If it changes what is
// held, the next errors follow from this one, so the path ends. Returns
// retProcessExit if the path ends, else retNext.
func (e *env) skipUnprovenInsn(in *linux.EBPFInstruction) (int, error) {
	frame := e.curState.curFunc()
	regs := &frame.regs
	def := e.defRegs[e.insnIdx]
	class := in.Code & 7
	op := in.Code & 0xf0
	if (class == ebpf.ClassJMP || class == ebpf.ClassJMP32) && op != ebpf.OpJA &&
		op != ebpf.OpCALL && op != ebpf.OpEXIT {
		_, err := e.pushStack(e.insnIdx+int(in.Offset)+1, e.insnIdx)
		return retNext, err
	}
	if class == ebpf.ClassLD || ((class == ebpf.ClassJMP || class == ebpf.ClassJMP32) && op != ebpf.OpCALL) {
		return retProcessExit, nil
	}
	// nothing follows bpf_throw(), see bpf_insn_successors()
	if class == ebpf.ClassJMP && e.callWritesHeld(in) {
		return retProcessExit, nil
	}
	// what it stores can be read
	for spi := range frame.stack {
		if e.mayWrite[e.insnIdx]&(1<<spi) == 0 {
			continue
		}
		t := &frame.stack[spi].slotType
		for i := range t {
			if t[i] == stackInvalid || t[i] == stackPoison {
				t[i] = stackMisc
			}
		}
	}
	for i := 0; i < ebpf.RegFP; i++ {
		if def&(1<<i) == 0 {
			continue
		}
		if class == ebpf.ClassJMP && i != 0 {
			markRegNotInit(&regs[i])
		} else {
			markRegUnknown(&regs[i])
		}
	}
	return retNext, nil
}

// restartLog is restart_log: the log is dropped when a pass starts, below
// level 2.
func (e *env) restartLog(level uint32, pos *int) {
	e.log.level = level
	*pos = min(*pos, len(e.log.buf))
	if level&logLevel2 != 0 {
		return
	}
	e.log.buf = e.log.buf[:*pos]
}

// resetPass is restore_snapshot of the initial state and bpf_flow_new_pass:
// what a pass writes outside of its states.
func (e *env) resetPass() {
	n := len(e.raw)
	e.err, e.errInsn = nil, 0
	e.imprecise, e.overLimit, e.callsJoined, e.joinedMem = false, false, false, false
	e.tooDeep, e.runOverBudget = false, false
	e.seen = make([]bool, n)
	e.ptrType = make([]regType, n)
	e.ctxAux = make([]ctxAux, n)
	e.helperAux = make([]*helpers.Proto, n)
	e.suspectAux = make([]uint64, n)
	e.code.packetWrite, e.code.directPacketAccess, e.code.usesOptval = false, false, false
	e.stackDepth = 0
	e.idGen = 0
	e.loopEntryCnt = 0
	e.pktPairs = nil
	e.head = nil
	e.curState, e.curFlow = nil, nil
	e.mem = e.memBase
	e.flowPrepare()
	for _, l := range e.loops {
		if l == nil {
			continue
		}
		l.thisPass = loopPerPass{}
		l.guarded = false
		l.leftoverEpoch = 0
	}
}

// checkPass is check_pass.
func (e *env) checkPass() error {
	if e.pass != 0 && e.log.level&logLevel2 != 0 {
		e.log.printf("pass %d\n", e.pass)
	}
	e.precisionNewPass()
	return e.checkFuncs()
}

// checkFuncs is check_funcs: run a pass from the initial state. Returns the
// first error.
func (e *env) checkFuncs() error {
	level := e.log.level
	e.resetPass()
	ret := e.doCheck()
	e.log.level = level
	e.passMaxCost = math.MaxUint64
	if e.err != nil {
		return e.err
	}
	return ret
}

// runPathSensitive is run_path_sensitive: if the error of a pass is real, the
// next passes get a small budget and the log gets a path to the error. To see
// if it is real, reproduce it with no joins. Check one path after another,
// depth first from the entry of the function, until the check of an insn in
// err_insns fails:
//   - there are no joins, each trip is peeled
//   - a state is dropped if a state with the same values in the deps was at the insn
//   - only a loop that is found to be infinite gets may_goto, see failingPathTrip
//
// That path is the failing path. The run accepts nothing. It is not the
// verdict: a path has ranges too, and a check can fail on it where the joined
// state is proven. runHasGuess: the run made a guess, on any of its paths.
// Then the failing path can be false, see fastForwardTrips. repeat: see
// logFailingPath. Returns the error on the path, nil if there is none.
func (e *env) runPathSensitive(repeat bool) error {
	budget := e.fp.budget
	e.pathSensitive = true
	e.runHasGuess = false
	e.err = nil
	ret := e.failingPathPrepare(repeat)
	if ret == nil {
		ret = e.checkFuncs()
	}
	e.pathSensitive = false
	// for the repeat
	if e.err != nil {
		e.fp.budget = budget
		if e.runHasGuess {
			e.log.printf("this path has a guess, its values can be wrong\n")
		}
		return e.err
	}
	return nil
}

// findFailingPath is find_failing_path: the path-sensitive runs, in their
// order:
//
//	trips of a loop without a trip count	1, any number, 3, 7, ...
//	which edge goes first			the shortest path; if over budget, the fall-through
//
// A function gets half of the budget that is left. last: the budget is twice
// the cost so far.
func (e *env) findFailingPath(last bool) error {
	fp := &e.fp
	if e.log.level&logLevel2 != 0 {
		e.log.printf("path-sensitive run after pass %d\n", e.pass)
	}
	if last {
		fp.budgetShift, fp.budget = 20, 2*e.cost
	} else {
		fp.budgetShift, fp.budget = uint32(min(e.pass+3, 20)), e.prec.budget/4
	}
	trips := uint32(1)
	fp.maxTrips = 1
	fp.fallthroughFirst = false
	for {
		start := e.cost
		err := e.runPathSensitive(false)
		if err != nil || e.overLimit || e.cost-start >= fp.budget {
			return err
		}
		fp.budget -= e.cost - start
		fp.fallthroughFirst = !fp.fallthroughFirst && e.runOverBudget
		if fp.fallthroughFirst {
			continue
		}
		if !e.runOverBudget && !e.tooDeep {
			return nil
		}
		if fp.maxTrips == 1 {
			fp.maxTrips = math.MaxUint32
		} else {
			trips = 2*trips + 1
			fp.maxTrips = trips
		}
	}
}

// logFailingPath is log_failing_path: repeat the last run. The verdict does
// not depend on the log, so it has no cost.
func (e *env) logFailingPath(level uint32, pos *int) error {
	insns, states, cost := e.insnProcessed, e.totalStates, e.cost
	e.restartLog(level, pos)
	ret := e.runPathSensitive(true)
	e.log.level = 0
	e.cost, e.insnProcessed, e.totalStates = cost, insns, states
	return ret
}

// doCheckAll is do_check_all: passes with more precision until a pass has no
// error, or no partition keeps more apart.
//
// Not ported, because the program has one function and no pads: hand_over_more,
// take_refs and try_more (nothing to hand over, so the answer is always no),
// pass_needs_restart (no may_goto sites, pads or late faults), the replay for
// an offloaded driver. The good pass and bpf_partition_for_pessimized are not
// either: a pass without error accepts, and the good pass that a later error
// falls back to would accept too; only the requirements that it reports can
// differ.
func (e *env) doCheckAll() error {
	e.precisionInit()
	e.maxMem = min(e.maxMem, e.mem+passMemBase+passMemPerInsn*uint64(len(e.raw)))
	e.memBase = e.mem
	level, pos := e.log.level, len(e.log.buf)
	quiet := level != 0 && level&logLevel2 == 0
	var err, pathErr error
	limit, logged, guess := false, false, false
	for e.pass = 0; ; e.pass += b2i(!e.forLog) {
		if e.pass == 0 || !quiet {
			e.restartLog(level, &pos)
		}
		ret := e.checkPass()
		if quiet {
			e.log.level = 0
		}
		more, merr := e.undoPrecision()
		dbgf("pass %d ret=%v err=%v errInsn=%d imprecise=%v more=%d merr=%v unproven=%v", e.pass, ret, e.err, e.errInsn, e.imprecise, more, merr, e.prec.thisPass.unproven)
		if merr != nil {
			err = merr
			break
		}
		if more > 0 {
			continue
		}
		if ret == nil {
			if e.forLog {
				break
			}
			err = nil
			break
		}
		if e.forLog {
			break
		}
		err = pathErr
		if err == nil {
			err = ret
		}
		limit = e.err == nil
		if !limit {
			// a valid program that no precision can prove must not use up the limit
			e.maxCost = min(e.maxCost, max(2*e.cost, partitionBudget))
			last := !e.imprecise
			real := last
			more, merr = e.partitionMore()
			dbgf("  partitionMore more=%d merr=%v by=%b imprecise=%v failingPathDue=%v", more, merr, e.prec.partitionedBy, e.imprecise, e.failingPathDue())
			if merr != nil && merr != linuxerr.E2BIG {
				err = merr
			}
			limit = merr != nil
			last = last || more != 1
			if !limit && pathErr == nil && (last || e.failingPathDue()) {
				pathErr = e.findFailingPath(last)
				if pathErr != nil {
					err = pathErr
					guess = e.runHasGuess
					logged = quiet && e.logFailingPath(level, &pos) == err
				}
				if pathErr != nil && !guess {
					e.maxCost = min(e.maxCost, e.cost+2*e.precisionFirstBudget())
				}
			}
			if real && guess && err == pathErr && pathErr != nil {
				err = ret
				logged = false
			}
			if !last {
				continue
			}
		}
		// reject: run a pass with an error once more, for the log. It has a
		// limit of its own.
		if logged || !quiet || (limit && e.pass == 0) {
			break
		}
		e.forLog = true
		quiet = false
		e.maxCost = 2 * e.cost
	}
	e.log.level = level
	if err == nil {
		e.restartLog(level, &pos)
	}
	if err != nil && (pathErr == nil || guess) && (limit || (e.forLog && e.err == nil)) {
		e.log.printf("the limit on cost or memory ended pass %d\n", e.pass)
	}
	return err
}

// valuesToEnd is values_to_end: how many values of reg are before the end of
// the order of the jump? 0 if all of them are.
func valuesToEnd(in *linux.EBPFInstruction, reg *regState) uint64 {
	op := in.Code & 0xf0
	sign := op == ebpf.OpJSGT || op == ebpf.OpJSGE || op == ebpf.OpJSLT || op == ebpf.OpJSLE
	first := uint64(0)
	if sign {
		first = 1 << 63
	}
	cnt32 := uint32(first>>32) - reg.r32.base
	cnt := first - reg.r64.base
	if in.Code&7 == ebpf.ClassJMP32 {
		if cnt32 <= reg.r32.size && reg.r32.size != math.MaxUint32 {
			return uint64(cnt32)
		}
		return 0
	}
	if cnt <= reg.r64.size && reg.r64.size != math.MaxUint64 {
		return cnt
	}
	return 0
}

// cutRange is cut_range: a jump can cut a range in two: 'x u>= 3' leaves -4..-1
// and 3 of -4..3. One range has both and all values between them. So a state
// that knows less is proven where this one is not. Do the jump for the values
// before the end of the order, then again for the values after it. Returns
// true if the current state has fewer values now.
func (e *env) cutRange(in *linux.EBPFInstruction, regno uint8, taken, notTaken *regState) (bool, error) {
	st := e.curState
	reg := &st.regs()[regno]
	front, back := *reg, *reg
	cnt := valuesToEnd(in, reg)
	op := in.Code & 0xf0
	equal := notTaken
	if op == ebpf.OpJEQ {
		equal = taken
	}
	// 'x != 0' is 'x u> 0'
	if (op == ebpf.OpJEQ || op == ebpf.OpJNE) && (equal.varOff.Value|equal.varOff.Mask)&math.MaxUint32 != 0 {
		return false, nil
	}
	if op == ebpf.OpJSET || reg.typ != scalarValue || cnt == 0 ||
		(valuesToEnd(in, taken) == 0 && valuesToEnd(in, notTaken) == 0) {
		return false, nil
	}
	e.imprecise = e.imprecise || e.err == nil
	if !e.pathSensitive && !e.xregInDeps(st, int(regno)) {
		return false, nil
	}
	if in.Code&7 == ebpf.ClassJMP32 {
		front.r32.size = uint32(cnt - 1)
		back.r32.base += uint32(cnt)
		back.r32.size -= uint32(cnt)
	} else {
		front.r64.size = cnt - 1
		back.r64.base += cnt
		back.r64.size -= cnt
	}
	scalarBoundsSync(&front.scalar)
	scalarBoundsSync(&back.scalar)
	if regIsEmpty(&front) || regIsEmpty(&back) {
		return false, nil
	}
	other, err := e.pushStack(e.insnIdx, e.insnIdx)
	if err != nil {
		return false, err
	}
	e.head[len(e.head)-1].again = true
	other.regs()[regno] = back
	*reg = front
	return true, nil
}
