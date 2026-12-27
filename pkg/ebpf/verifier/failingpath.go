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

// Help for the path-sensitive run: kernel/bpf/failing_path.c at Linux
// a79543c1, failing_path_trip and fast_forward_trips of verifier.c,
// bpf_flow_save_header_state of flow.c, bpf_values_grew_in_deps and
// bpf_live_types_go_over of precision.c. If the error of a pass is real, the
// next passes get a small budget and the log gets a path to the error. The run
// reproduces the error with no joins. The path on which the check fails again
// is the failing path.
//
//	entry --> ... --> state --+--> 2 hops --> unproven insn		goes first
//	                          +--> 9 hops --> unproven insn
//	                          +--> no path				is dropped
//
// One function: no calls, so the hops have no frames, no callee and no
// may_goto edge that leaves the function (compute_hops).

import (
	"math"

	"gvisor.dev/gvisor/pkg/ebpf"
)

const noPath = math.MaxUint32 / 2 // NO_PATH

// hasher mixes 64-bit values. The kernel uses bpf_hash64; any mix of the same
// inputs does, a collision only drops a path.
type hasher uint64

func (h *hasher) add(v uint64) {
	x := uint64(*h) + v + 0x9e3779b97f4a7c15
	x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
	x = (x ^ x>>27) * 0x94d049bb133111eb
	*h = hasher(x ^ x>>31)
}

// failingPath is what struct bpf_precision and struct bpf_env keep for the
// runs.
type failingPath struct {
	hopsToErr, hopsToExit []uint32
	seen                  []uint64
	seenBits, seenCnt     uint32
	// due: the masks or the budget are new
	due bool
	// the masks of bpf_jumps_see_same and what they were made for
	loopControlDeps, newDataDeps       []xmask
	loopControlDepsFor, newDataDepsFor uint32
	controlSeeds                       bitset
	loopCarried                        xmask
	loopCarriedAt                      int // -1: none

	// find_failing_path
	budgetShift, maxTrips uint32
	budget, maxCost       uint64
	fallthroughFirst      bool
}

// failingPathDue is bpf_failing_path_is_due.
func (e *env) failingPathDue() bool {
	return e.fp.due || e.prec.partitionedBy == 1<<partitionAddDeps
}

func shorter(hops *uint32, via uint32) bool {
	if via+1 >= *hops {
		return false
	}
	*hops = via + 1
	return true
}

// computeHops is compute_hops: for each insn the number of edges to an
// unproven insn and to the exit of its function. The first unproven insn is
// nearer than the other ones.
func (e *env) computeHops() error {
	fp := &e.fp
	p := e.prec
	n := len(e.raw)
	for i := 0; i < n; i++ {
		switch {
		case !p.errInsns[i]:
			fp.hopsToErr[i] = noPath
		case i == p.firstUnprovenInsn:
			fp.hopsToErr[i] = 0
		default:
			fp.hopsToErr[i] = uint32(n)
		}
		fp.hopsToExit[i] = noPath
		if in := &e.raw[i]; in.Code == ebpf.ClassJMP|ebpf.OpEXIT {
			fp.hopsToExit[i] = 0
		}
	}
	for changed := true; changed; {
		changed = false
		for _, i := range e.postorder {
			for _, t := range e.insnSuccessors(i) {
				toErr := shorter(&fp.hopsToErr[i], fp.hopsToErr[t])
				toExit := shorter(&fp.hopsToExit[i], fp.hopsToExit[t])
				changed = changed || toErr || toExit
			}
		}
		if err := e.addCostAndCheck(uint64(n), costXreg); err != nil {
			return err
		}
	}
	return nil
}

// failingPathMayEndAt is bpf_failing_path_may_end_at.
func (e *env) failingPathMayEndAt(idx int) bool {
	return idx >= 0 && idx < len(e.raw) && e.prec.errInsns[idx]
}

// failingPathHops is bpf_failing_path_hops: the number of edges from st to an
// unproven insn. MaxUint32 if there is no path.
func (e *env) failingPathHops(st *verifierState) uint32 {
	h := e.fp.hopsToErr[st.insnIdx]
	if h < noPath {
		return h
	}
	return math.MaxUint32
}

// hashJoinKey is bpf_hash_join_key.
func (e *env) hashJoinKey(st *verifierState) hasher {
	var h hasher
	h.add(uint64(st.insnIdx))
	for _, r := range st.refs {
		h.add(uint64(r.id))
	}
	for _, f := range st.frame {
		for i := range f.loopStack {
			en := &f.loopStack[i]
			trip := uint64(math.MaxUint32)
			if en.peeled {
				trip = uint64(en.trip)
			}
			h.add(trip)
		}
		for i := range f.stack {
			if s := slotReg(f, i); s != nil && f.stack[i].slotIsHeld() {
				h.add(uint64(i))
				h.add(uint64(s.typ))
				h.add(uint64(s.id))
				h.add(uint64(s.parentID))
			}
		}
	}
	return h
}

// hashValue hashes what the register has before grew_once.
func hashValue(r *regState, h hasher) hasher {
	for _, v := range [...]uint64{uint64(r.typ), uint64(r.id), uint64(uint32(r.rng)), uint64(uint32(r.pktMinLen)),
		uint64(r.frameno), uint64(r.memSize), uint64(r.parentID), uint64(r.mapUID),
		r.varOff.Value, r.varOff.Mask, r.r64.base, r.r64.size,
		uint64(r.r32.base), uint64(r.r32.size), uint64(r.base), uint64(r.step)} {
		h.add(v)
	}
	return h
}

// hashState is hash_state: the join key, the values of the deps, and which of
// them have one sym.
func (e *env) hashState(st *verifierState) uint64 {
	p := e.prec
	h := e.hashJoinKey(st)
	for fr := uint32(0); fr <= st.curframe; fr++ {
		f := st.frame[fr]
		n := min(maskWords*64, maxExtReg+len(f.stack))
		all := p.typeApart[st.insnIdx].below(n)
		ctl := p.control[st.insnIdx].below(n)
		all.or(&ctl)
		e.addCost(uint64(2*all.weight()), costXreg)
		h.add(e.equationsHash(st, fr, &all, n))
		for x := 0; x < n; x++ {
			if !all.has(x) {
				continue
			}
			var tmp regState
			if r := e.xregValue(f, x, &tmp); r != nil {
				h.add(uint64(x))
				h = hashValue(r, h)
			}
			if spi := x - maxExtReg; spi >= 0 && spi < len(f.stack) {
				for _, b := range f.stack[spi].slotType {
					h.add(uint64(b))
				}
			}
		}
	}
	return uint64(h)
}

func addToSet(set []uint64, bits uint32, hash uint64) bool {
	mask := uint64(1)<<bits - 1
	i := hash & mask
	for ; set[i] != 0; i = (i + 1) & mask {
		if set[i] == hash {
			return false
		}
	}
	set[i] = hash
	return true
}

// failingPathWasHere is bpf_failing_path_was_here: true if a path was at this
// insn with the same hash_state(). A collision drops a path.
func (e *env) failingPathWasHere(st *verifierState) bool {
	fp := &e.fp
	size := uint64(1) << fp.seenBits
	if uint64(2*fp.seenCnt+2) > size || fp.seen == nil {
		set := make([]uint64, 2*size)
		for _, h := range fp.seen {
			if h != 0 {
				addToSet(set, fp.seenBits+1, h)
			}
		}
		e.mem += size * 8
		fp.seen = set
		fp.seenBits++
	}
	if !addToSet(fp.seen, fp.seenBits, e.hashState(st)|1) {
		return true
	}
	fp.seenCnt++
	return false
}

// selectsPathAgain is selects_path_again: the insn at idx selects what runs
// next, and a path can get to it more than once.
func (e *env) selectsPathAgain(idx int) bool {
	if e.loopAtIndex(idx) < 0 {
		return false
	}
	return insnIsCondJump(decodeInsn(&e.raw[idx]))
}

// jumpsSeeSame is bpf_jumps_see_same: a path came around a loop from old to
// new. Do the jumps that it can get to again see the same values? Then it can
// take the same edges again. ivJumpIdx: ignore the jump that tests the iv, -1
// if there is none. iv: each trip adds a constant to these xregs. Are all
// other loop-carried xregs the same too, and not computed from these? Returns
// 1 for yes.
func (e *env) jumpsSeeSame(old, cur *verifierState, ivJumpIdx int, iv *xmask) (int, error) {
	fp := &e.fp
	masks, madeFor := fp.newDataDeps, &fp.newDataDepsFor
	if ivJumpIdx < 0 {
		masks, madeFor = fp.loopControlDeps, &fp.loopControlDepsFor
	}
	var loopCarried xmask
	key := uint32(int32(2*ivJumpIdx)) + uint32(b2i(iv == nil))
	var c stateCmp
	if iv != nil {
		loopCarried[0] = uint64(e.liveRegsBefore[old.insnIdx]) & xregRegs
		slots := slotsToXregs(e.liveStack[old.insnIdx])
		loopCarried.or(&slots)
		loopCarried.andNot(iv)
	}
	if *madeFor == key {
		e.compareStates(old, cur, &masks, nil, &c)
		// masks that were made for other iv can miss an xreg
		if c.all != 0 || loopCarried.subsetOf(&fp.loopCarried) {
			return b2i(c.all == 0), nil
		}
	}
	for i := range e.raw {
		fp.controlSeeds[i] = i != ivJumpIdx && e.selectsPathAgain(i)
	}
	if iv != nil {
		fp.loopCarried = loopCarried
		fp.loopCarriedAt = old.insnIdx
	}
	err := e.computeDeps(masks, fp.controlSeeds)
	fp.loopCarriedAt = -1
	if err != nil {
		return 0, err
	}
	*madeFor = key
	e.compareStates(old, cur, &masks, nil, &c)
	return b2i(c.all == 0), nil
}

// failingPathPrepare is bpf_failing_path_prepare. repeat: start like the last
// run.
func (e *env) failingPathPrepare(repeat bool) error {
	fp := &e.fp
	n := len(e.raw)
	if fp.hopsToErr == nil {
		fp.hopsToErr, fp.hopsToExit = make([]uint32, n), make([]uint32, n)
		fp.loopControlDeps, fp.newDataDeps = make([]xmask, n), make([]xmask, n)
		fp.controlSeeds = make(bitset, n+1)
		fp.loopCarriedAt = -1
	}
	for _, l := range e.prec.loops {
		if repeat {
			l.infinite = l.wasInfinite
		}
		l.wasInfinite = l.infinite
	}
	fp.due = false
	for i := range fp.seen {
		fp.seen[i] = 0
	}
	fp.seenCnt, fp.newDataDepsFor = 0, 0
	if repeat {
		return nil
	}
	return e.computeHops()
}

// flowSaveHeaderState is bpf_flow_save_header_state: the paths that continue
// from the current state share a copy of it.
func (e *env) flowSaveHeaderState(en *loopStackEntry) {
	e.addCost(uint64(xregCount(e.curState)), costCopy)
	en.headerState = &headerState{st: copyVerifierState(e.curState)}
}

// valuesGrewInDeps is bpf_values_grew_in_deps: does new have more in the deps?
func (e *env) valuesGrewInDeps(old, cur *verifierState) bool {
	var c stateCmp
	e.compareStates(old, cur, nil, nil, &c)
	return c.all&cmpNew != 0
}

// liveTypesGoOver is bpf_live_types_go_over: does the pass go over the budget
// now? Then all hashes change. apartCost: the cost of this pass without the
// states that were alone.
func (e *env) liveTypesGoOver(apartCost uint64) bool {
	p := e.prec
	if e.pathSensitive || p == nil || p.liveTypesOver {
		return false
	}
	p.liveTypesOver = apartCost > p.liveTypesCost || e.mem > p.startMem+p.liveTypesMem
	return p.liveTypesOver
}

// fastForwardTrips is fast_forward_trips: a path-sensitive run is in a loop
// with a trip count. If only the jump on the iv depends on the xregs that
// moved, the path can take the same edges again and again. Two trips show a
// step also for 'sum += i', and more than 2^32 trips also for a ring index. If
// the steps are not constant, the skip or "infinite" is a guess. If the bound
// moved, there is no skip. A later saved trip can have the same bound.
// Returns 1 if it skipped these trips.
func (e *env) fastForwardTrips(en *loopStackEntry) (int, error) {
	cur, old := e.curState, en.headerState.st
	saved := old.curFunc().topLoop()
	period := uint64(en.trip - saved.trip)
	infinite := en.tripsLeft > maxTrips
	if period == 0 {
		return 0, nil
	}
	factor := (en.tripsLeft - 1) / period
	var iv xmask
	// the answer needs a walk over the program
	if (infinite && en.loop.infinite) || (!infinite && en.tripsLeft <= period) ||
		(!infinite && saved.exitThreshold != en.exitThreshold) ||
		uint64(en.trip)*uint64(en.loop.nrInsns) < uint64(len(e.raw)) {
		return 0, nil
	}
	e.fastForwardXregs(old, cur, 0, &iv)
	var ivArg *xmask = &iv
	if infinite {
		ivArg = nil
	}
	n, err := e.jumpsSeeSame(old, cur, int(en.ivJumpIdx), ivArg)
	if err != nil || n <= 0 {
		return n, err
	}
	guess := !e.stepsAreConstant(en, &iv, infinite, factor)
	if infinite {
		en.loop.infinite = true
		en.loop.infiniteIsGuess = guess || e.runHasGuess
		return 0, nil
	}
	e.runHasGuess = e.runHasGuess || guess
	e.fastForwardXregs(old, cur, factor, &iv)
	en.ivJumpIdx = 0
	en.tripsLeft = 1
	return 1, nil
}

// failingPathTrip is failing_path_trip: a path of a path-sensitive run starts
// a trip. Compare it with the state in which it started trip 0, 1, 2, 4, ...
// If the jumps see the same values, the loop is infinite and needs may_goto.
// With a trip count the path makes that many trips. Else it makes up to
// failing_path_max_trips. Returns 1 if it ends here.
func (e *env) failingPathTrip(en *loopStackEntry) (int, error) {
	cur := e.curState
	l := en.loop
	if en.trip > e.fp.maxTrips && (en.tripsLeft == 0 || en.tripsLeft > maxTrips) {
		e.tooDeep = true
		return 1, nil
	}
	if en.headerState != nil {
		old := en.headerState.st
		mine := *en
		*en = *old.curFunc().topLoop()
		same := sameJoinKey(old, cur)
		*en = mine
		n := 0
		var err error
		if same {
			if en.tripsLeft != 0 {
				n, err = e.fastForwardTrips(en)
			} else {
				n, err = e.jumpsSeeSame(old, cur, -1, nil)
			}
		}
		if err != nil {
			return 0, err
		}
		if n != 0 && en.tripsLeft != 0 {
			e.flowSaveHeaderState(en)
			return 0, nil
		}
		if n != 0 && !l.infinite && !l.rtBounded {
			l.infinite = true
			// the next runs keep it
			l.infiniteIsGuess = e.runHasGuess
			e.flowNeedsGuard(l)
			return 0, nil
		} else if n != 0 && !e.valuesGrewInDeps(old, cur) {
			return 1, nil
		}
	}
	if en.tripIsSaved() {
		e.flowSaveHeaderState(en)
	}
	return 0, nil
}
