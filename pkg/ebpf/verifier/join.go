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

// Join of verifier states: kernel/bpf/join.c at Linux a79543c1.
//
// Stub: the equation and pad hooks of bpf_states_join are stage 4b's. A bound
// that grows in a loop moves to the constants of the loop if its xreg is in
// the deps (a pass after an error), else to the built-in thresholds of
// scalar_widen.

import (
	"math"

	"gvisor.dev/gvisor/pkg/ebpf"
)

type joiner struct {
	e *env
	// dst is the state that the xreg is in, for bpf_xreg_in_deps.
	dst    *verifierState
	xregno int
	err    error
	// leftoverLoop: the states are at its header, in its leftover.
	leftoverLoop *loop
	widen        bool
}

// joinRange is join_range: a number can grow in each trip. The bound that
// moved goes to a threshold, a guess that the state which comes back to the
// header is compared with. Only a number on a cycle grows again and again, so
// the first growth is a join.
func (j *joiner) joinRange(dst, src *regState) {
	minThreshold, maxThreshold := int64(math.MinInt64), int64(math.MaxInt64)
	old := *dst
	if scalarEqual(&dst.scalar, &src.scalar) {
		return
	}
	scalarUnion(&dst.scalar, &src.scalar)
	if j.leftoverLoop != nil && !scalarEqual(&dst.scalar, &old.scalar) {
		if j.widen && old.grewOnce {
			// Two pointers are compared by their offsets up to there.
			if dst.typ != scalarValue {
				if dst.r64.smax() < maxVarOff {
					maxThreshold = maxVarOff - 1
				}
				if dst.r64.smin() > -maxVarOff {
					minThreshold = -maxVarOff + 1
				}
			}
			// at the constant or one before it, and the largest step or this step further
			inDeps := j.e.xregInDeps(j.dst, j.xregno)
			if inDeps && j.err == nil {
				j.err = j.e.collectThresholds(j.leftoverLoop)
			}
			l := j.leftoverLoop
			for i := 0; i < 6 && inDeps && j.err == nil; i++ {
				var off int64
				switch {
				case i&4 != 0:
					off = dst.r64.smax() - old.r64.smax()
				case i&2 != 0:
					off = int64(l.maxStep)
				}
				off -= int64(i & 1)
				n := l.thresholdsBelow(dst.r64.smax() - off)
				if n < len(l.thresholds) && l.thresholds[n]+off >= dst.r64.smax() {
					maxThreshold = min(maxThreshold, l.thresholds[n]+off)
				}
				off = 0
				switch {
				case i&4 != 0:
					off = dst.r64.smin() - old.r64.smin()
				case i&2 != 0:
					off = int64(l.minStep)
				}
				off += int64(i & 1)
				n = l.thresholdsBelow(dst.r64.smin() - off + 1)
				if n > 0 && l.thresholds[n-1]+off <= dst.r64.smin() {
					minThreshold = max(minThreshold, l.thresholds[n-1]+off)
				}
			}
			scalarWiden(&dst.scalar, &old.scalar, minThreshold, maxThreshold)
		}
		dst.grewOnce = true
	}
	if !scalarSubsumesReg(dst, &old) || !scalarSubsumesReg(dst, src) {
		scalarSetUnknown(&dst.scalar)
	}
}

// joinPktID is join_pkt_id: pointers to the packet that share an id keep
// their displacement. No id is an id too: the start of the packet plus a
// constant, see find_good_pkt_pointers().
func (j *joiner) joinPktID(ra, rb *regState) uint32 {
	e := j.e
	n := pktPair{ra.id, rb.id, rb.r64.base - ra.r64.base, ra.typ, ra.id}
	taken := ra.id == 0
	e.addCost(uint64(len(e.pktPairs)), costScan)
	for _, p := range e.pktPairs {
		if p.old == n.old && p.cur == n.cur && p.delta == n.delta && p.typ == n.typ {
			return p.id
		}
		taken = taken || p.id == ra.id
	}
	if taken && (n.old != 0 || n.cur != 0 || n.delta != 0) {
		n.id = e.newID()
	}
	e.pktPairs = append(e.pktPairs, n)
	return n.id
}

// joinPkt is join_pkt: the bytes that are left after the pointer in both
// states are left in the join.
func (j *joiner) joinPkt(dst, src *regState) {
	old := *dst
	both := cnum64Union(old.r64, src.r64)
	dst.id = j.joinPktID(&old, src)
	j.joinRange(dst, src)
	dst.pktMinLen = min(pktMinLen(&old), pktMinLen(src))
	if old.r64.size == dst.r64.size && src.r64.size == dst.r64.size {
		if old.rng != src.rng {
			dst.rng = max(min(old.rng, src.rng), 0)
		}
		return
	}
	if pktHasBytesLeft(&old) && pktHasBytesLeft(src) && pktHasBytesLeft(dst) {
		dst.rng = int32(dst.r64.smax() + min(pktBytesLeft(&old), pktBytesLeft(src)))
	} else {
		dst.rng = 0
	}
	dst.rng = max(dst.rng, dst.pktMinLen)
	// Pointers that share an id have ranges of the same size.
	if dst.r64.umax() > maxPacketOff || dst.r64.size != both.size {
		dst.id = j.e.newID()
	}
}

// joinPlainMem is join_plain_mem: two pointers to plain memory point to mem
// of the smaller size.
func (j *joiner) joinPlainMem(dst, src *regState) bool {
	size := min(j.e.plainMemSize(dst), j.e.plainMemSize(src))
	if size == 0 || typeFlag(dst.typ) != typeFlag(src.typ) || dst.id != src.id {
		return false
	}
	j.e.joinedMem = true
	dst.typ = ptrToMem | typeFlag(dst.typ)
	dst.clearUnion()
	dst.memSize = size
	dst.mapUID = 0
	return true
}

// joinReg is join_reg.
func (j *joiner) joinReg(dst, src *regState) {
	fromUnproven := dst.fromUnproven || (src != nil && src.fromUnproven)
	switch {
	case src == nil || dst.typ == notInit ||
		!(j.e.sameTypeAndObject(dst, src) || j.joinPlainMem(dst, src)):
		markRegNotInit(dst)
	case typeIsPktPointer(dst.typ):
		j.joinPkt(dst, src)
	case baseType(dst.typ) != ptrToArena: // its offset is not tracked
		j.joinRange(dst, src)
	}
	dst.fromUnproven = fromUnproven
}

// joinByte is join_byte: what a byte of a slot is if the number in the slot
// is not known.
func joinByte(s *stackState, i int) uint8 {
	if s.slotType[i] != stackSpill {
		return s.slotType[i]
	}
	if registerIsNull(&s.spilled) {
		return stackZero
	}
	return stackMisc
}

func byteIsSet(t uint8) bool { return t != stackInvalid && t != stackPoison }

// joinSlot is join_slot.
func (j *joiner) joinSlot(dst, src *stackState) {
	ptrType := stackSpill
	// It is in the join_key.
	if dst.slotIsHeld() {
		return
	}
	if dst.slotType == src.slotType {
		if dst.isSpilledReg() {
			j.joinReg(&dst.spilled, &src.spilled)
		}
		return
	}
	ptr := (dst.isSpilledReg() && !dst.isSpilledScalarReg()) ||
		(src.isSpilledReg() && !src.isSpilledScalarReg())
	// A byte that is possibly not written is not read, not even into an
	// unreadable register.
	for i := 0; i < regSize && !j.e.allowUninitStack; i++ {
		if !byteIsSet(dst.slotType[i]) || !byteIsSet(src.slotType[i]) {
			ptrType = stackInvalid
		}
	}
	for i := 0; i < regSize; i++ {
		x := joinByte(dst, i)
		y := joinByte(src, i)
		switch {
		case ptr:
			dst.slotType[i] = ptrType
		case !byteIsSet(x) || x == y:
			dst.slotType[i] = x
		case !byteIsSet(y):
			dst.slotType[i] = stackInvalid
		default:
			dst.slotType[i] = stackMisc
		}
	}
	markRegNotInit(&dst.spilled)
}

// joinFunc is join_func.
func (j *joiner) joinFunc(dst, src *funcState, liveRegs uint16) {
	var invalidSlot stackState
	for i := range dst.loopStack {
		d, s := &dst.loopStack[i], &src.loopStack[i]
		d.trip = max(d.trip, s.trip)
		d.heldCnt = min(d.heldCnt, s.heldCnt)
	}
	for i := 0; i < ebpf.RegFP; i++ {
		j.xregno = i
		if liveRegs&(1<<i) != 0 {
			j.joinReg(&dst.regs[i], &src.regs[i])
		} else {
			markRegNotInit(&dst.regs[i])
		}
	}
	// Slots that only src has are unreadable.
	for i := range dst.stack {
		s := &invalidSlot
		if i < len(src.stack) {
			s = &src.stack[i]
		}
		j.xregno = maxExtReg + i
		j.joinSlot(&dst.stack[i], s)
	}
	if src.callbackDepth < dst.callbackDepth {
		dst.callbackDepth = src.callbackDepth
	}
}

// joinTripIndex is join_trip_index (equation.c). Without equations nothing
// limits the trip index: bpf_guess_trip_threshold gives S64_MAX when widen,
// so the loop has no trip count (flowCheckTripCounts).
func (e *env) joinTripIndex(dst, src *verifierState, leftover *loop, widen bool) {
	for fr := uint32(0); fr <= dst.curframe; fr++ {
		d, s := dst.frame[fr].loopStack, src.frame[fr].loopStack
		for i := range d {
			en, sr := &d[i], &s[i]
			old := en.tripIndex
			scalarUnion(&en.tripIndex, &sr.tripIndex)
			// An outer loop still has to find its thresholds.
			en.tripWidened = en.tripWidened || sr.tripWidened ||
				(widen && old.grewOnce && en.loop.header == dst.insnIdx)
			if en.loop == leftover {
				en.exitThreshold = sr.exitThreshold
			} else {
				en.exitThreshold = max(en.exitThreshold, sr.exitThreshold)
			}
			if leftover == nil || scalarEqual(&en.tripIndex, &old) {
				continue
			}
			var threshold uint64
			if widen {
				threshold = math.MaxInt64
			}
			en.tripIndex.grewOnce = true
			if threshold == 0 || threshold < en.tripIndex.r64.umax() {
				continue
			}
			en.tripWidened = true
			if threshold != math.MaxInt64 {
				en.loop.exitTrip = max(en.loop.exitTrip, threshold+1)
			}
			scalarSetUnknown(&old)
			old.r64 = cnum64FromURange(en.tripIndex.r64.umin(), threshold)
			scalarBoundsSync(&old)
			scalarUnion(&en.tripIndex, &old)
		}
	}
}

// statesJoin is bpf_states_join: make dst describe all that dst or src
// describe. They have the same join_key. Both are speculative, or neither.
// leftover: the states are at its header, in its leftover. widen: src came
// around it.
func (e *env) statesJoin(dst, src *verifierState, leftover *loop, widen bool) error {
	j := &joiner{e: e, dst: dst, leftoverLoop: leftover, widen: widen}
	e.addCost(uint64(xregCount(dst)), costXreg)
	e.imprecise = e.imprecise || e.err == nil
	dst.suspectLoops |= src.suspectLoops
	e.pktPairs = e.pktPairs[:0]
	e.joinTripIndex(dst, src, leftover, leftover != nil && widen)
	for fr := uint32(0); fr <= dst.curframe; fr++ {
		j.joinFunc(dst.frame[fr], src.frame[fr], e.frameLiveRegs(dst, fr))
	}
	if j.err != nil {
		return j.err
	}
	return e.renumberIDs(dst)
}
