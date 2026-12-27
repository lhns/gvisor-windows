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

// Which states a pass keeps apart: kernel/bpf/precision.c and precision.h at
// Linux a79543c1. Pass 0 joins all numbers. After an error the next pass keeps
// more apart (trace partitioning). An insn whose check fails is unproven; a
// later pass can prove it. The deps are the xregs that the unproven insn
// depends on: data_deps (their value flows into an operand of the insn) and
// control_deps (their value flows into a jump that can skip the insn).
//
// Cut from the source, because the program has one function and no
// equations: the per-function masks (one mask per insn), taken_funcs, calls
// (call_insns, unproven_funcs, find_calls_to_unproven, bpf_hash_args,
// bpf_call_needs_frames, in_frames and PARTITION_IN_FRAMES), the held
// references (held_insns, reads_held: an unproven insn that acquires or
// releases a reference does not ask for the regs that do it), the fork of a
// stack load (needs_ptr_insns, makes_ptr_insns), hops and the failing path
// (4c), linear_xregs, the range of one data dep
// that flow_find sorts by (the gap test of bpf_must_keep_apart decides the
// same), the budget of bpf_hash_live_types (live_types_over).
//
// A mask has one bit per xreg: r0 to r10, then from MAX_BPF_EXT_REG one bit
// for each 8 byte stack slot.

import (
	"math"
	"math/bits"

	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

const (
	maxExtReg     = 14 // MAX_BPF_EXT_REG
	maxStackSlots = stackLimit / regSize
	maskWords     = (maxExtReg + maxStackSlots + 63) / 64
	xregRegs      = 1<<10 - 1 // XREG_REGS: r0 to r9

	// BPF_MIN_BUDGET and BPF_PARTITION_BUDGET.
	minBudget       = maxCost >> 12
	partitionBudget = maxCost / 3
	liveTypesPart   = 64 // LIVE_TYPES_PART: of the limits
)

// xmask is a set of xregs.
type xmask [maskWords]uint64

func (m *xmask) set(i int)      { m[i/64] |= 1 << (i % 64) }
func (m *xmask) has(i int) bool { return m[i/64]&(1<<(i%64)) != 0 }
func (m *xmask) or(o *xmask) {
	for i := range m {
		m[i] |= o[i]
	}
}
func (m *xmask) andNot(o *xmask) {
	for i := range m {
		m[i] &^= o[i]
	}
}
func (m *xmask) and(o *xmask) {
	for i := range m {
		m[i] &= o[i]
	}
}
func (m *xmask) empty() bool { return *m == xmask{} }
func (m *xmask) intersects(o *xmask) bool {
	for i := range m {
		if m[i]&o[i] != 0 {
			return true
		}
	}
	return false
}
func (m *xmask) subsetOf(o *xmask) bool {
	for i := range m {
		if m[i]&^o[i] != 0 {
			return false
		}
	}
	return true
}
func (m *xmask) weight() int {
	n := 0
	for i := range m {
		n += bits.OnesCount64(m[i])
	}
	return n
}

// below keeps the xregs under n.
func (m xmask) below(n int) xmask {
	for i := range m {
		switch {
		case n >= 64*(i+1):
		case n <= 64*i:
			m[i] = 0
		default:
			m[i] &= 1<<(n%64) - 1
		}
	}
	return m
}

// slotsToXregs is bpf_add_slots: the slot mask as xregs.
func slotsToXregs(slots uint64) (m xmask) {
	for i := 0; i < maxStackSlots; i++ {
		if slots&(1<<i) != 0 {
			m.set(maxExtReg + i)
		}
	}
	return m
}

func xregOfSlot(spi int) int { return maxExtReg + spi }

// bitset is a bitmap of insns.
type bitset []bool

func (b bitset) empty() bool {
	for _, v := range b {
		if v {
			return false
		}
	}
	return true
}
func (b bitset) clear() {
	for i := range b {
		b[i] = false
	}
}
func (b bitset) or(o bitset) {
	for i := range b {
		b[i] = b[i] || o[i]
	}
}
func (b bitset) andNot(o bitset) {
	for i := range b {
		b[i] = b[i] && !o[i]
	}
}
func (b bitset) and(o bitset) {
	for i := range b {
		b[i] = b[i] && o[i]
	}
}
func (b bitset) subsetOf(o bitset) bool {
	for i := range b {
		if b[i] && !o[i] {
			return false
		}
	}
	return true
}
func (b bitset) weight() (n int) {
	for _, v := range b {
		if v {
			n++
		}
	}
	return n
}

// first is the first insn in the set, or the number of insns (the last
// element of a bitset is always clear).
func (b bitset) first() int {
	for i, v := range b {
		if v {
			return i
		}
	}
	return len(b) - 1
}

// The partitions, in the order that bpf_partition_more() tries them.
const (
	partitionAddDeps = iota
	partitionPeel
	partitionPeeledApart
	partitionTransitiveDeps
	partitionDisjointApart
	partitionLoopDisjointApart
	partitionPeelMore
	partitionInFrames
	partitionTooCostly // in loop.tried
	numPartitions      = partitionInFrames + 1
)

// precPass is struct precision_per_pass.
type precPass struct {
	unproven, badRead               bitset
	suspectLoops, firstSuspectLoops uint64
	disjointJoined                  bool
	overBudget, callsJoined         bool
}

// maskSet is what precision.c copies as five masks: data_deps and the others.
type maskSet struct {
	data, control, disjointApart, typeApart []xmask
}

func (s *maskSet) copyFrom(o *maskSet) {
	copy(s.data, o.data)
	copy(s.control, o.control)
	copy(s.disjointApart, o.disjointApart)
	copy(s.typeApart, o.typeApart)
}

func newMaskSet(n int) maskSet {
	return maskSet{make([]xmask, n), make([]xmask, n), make([]xmask, n), make([]xmask, n)}
}

// precision is struct bpf_precision.
type precision struct {
	// have: the masks are allocated (alloc_masks); data_deps is nil before.
	have bool
	maskSet
	// the masks before the last partition, and the ones that helped
	undo, kept maskSet
	// of the unproven insns of the last pass
	newData, newControl []xmask
	thisPass, lastPass  precPass

	badValue, lastUnproven, badReadDone, earlierUnproven bitset
	controlSeeds, controlled, controlledDone, defInsns   bitset
	errInsns                                             bitset
	firstUnprovenInsn                                    int // len(insns) if none
	lastUnprovenLeft                                     int
	loops                                                []*loop
	startCost, passCost                                  uint64
	budget, budgetLeft                                   uint64
	goodBudget                                           uint64
	partitionedBy, tooCostly                             uint16 // bits of partition*
	budgetGrew, newNospec                                bool
	joinLiveTypes                                        bool
	// bpf_hash_live_types is over its budget: states are joined whatever
	// their types, see liveTypesGoOver.
	liveTypesOver               bool
	liveTypesCost, liveTypesMem uint64
	startMem                    uint64

	// apartXregno is per insn, see bpf_range_of_data_dep: what kept two states
	// apart at the insn. Only noted: flow_find's interval is not ported.
	apartXregno []uint16
}

// precisionInit is bpf_precision_init.
func (e *env) precisionInit() {
	n := len(e.raw)
	nb := n + 1
	p := &precision{
		badValue: make(bitset, nb), lastUnproven: make(bitset, nb), badReadDone: make(bitset, nb),
		earlierUnproven: make(bitset, nb), controlSeeds: make(bitset, nb), controlled: make(bitset, nb),
		controlledDone: make(bitset, nb), defInsns: make(bitset, nb), errInsns: make(bitset, nb),
		apartXregno:       make([]uint16, n),
		firstUnprovenInsn: n,
	}
	p.thisPass = newPrecPass(n)
	p.lastPass = newPrecPass(n)
	p.passCost = e.cost
	p.liveTypesCost = e.maxCost / liveTypesPart
	p.liveTypesMem = e.maxMem / liveTypesPart
	p.budget = max(2*p.passCost, minBudget)
	p.budgetLeft = p.budget
	for i := range e.loops {
		l := e.loops[i]
		if l == nil || l.suspectBit != 0 {
			continue
		}
		l.suspectBit = 1 << (len(p.loops) % 64)
		p.loops = append(p.loops, l)
	}
	e.prec = p
}

func newPrecPass(n int) precPass {
	return precPass{unproven: make(bitset, n+1), badRead: make(bitset, n+1)}
}

// The accessors of the masks at a state, bpf_frame_mask for the one frame.
func (e *env) maskAt(masks []xmask, st *verifierState) xmask { return masks[st.insnIdx] }

// xregInDataDeps is bpf_xreg_in_data_deps.
func (e *env) xregInDataDeps(st *verifierState, xregno int) bool {
	return e.prec != nil && e.prec.have && e.prec.data[st.insnIdx].has(xregno)
}

// xregInDeps is bpf_xreg_in_deps.
func (e *env) xregInDeps(st *verifierState, xregno int) bool {
	if e.prec == nil || !e.prec.have {
		return false
	}
	return e.prec.data[st.insnIdx].has(xregno) || e.prec.control[st.insnIdx].has(xregno)
}

// slotValue is slot_value: the value in a slot, nil if the slot has bytes of
// several types. If the slot has no register it is in tmp.
func (e *env) slotValue(f *funcState, spi int, tmp *regState) *regState {
	byteTypes := uint32(1) << stackInvalid
	if spi < len(f.stack) {
		slot := &f.stack[spi]
		if slot.isSpilledReg() || slot.slotIsHeld() {
			return &slot.spilled
		}
		byteTypes = 0
		for i := 0; i < regSize; i++ {
			byteTypes |= 1 << slot.slotType[i]
		}
	}
	byteTypes &^= 1 << stackPoison
	if e.allowUninitStack && byteTypes&(1<<stackInvalid) != 0 {
		byteTypes = byteTypes&^(1<<stackInvalid) | 1<<stackMisc
	}
	switch {
	case byteTypes == 1<<stackZero:
		*tmp = regState{typ: scalarValue}
		markRegKnown(tmp, 0)
	case byteTypes == 1<<stackMisc:
		markRegUnknown(tmp)
	case byteTypes&^(1<<stackInvalid) == 0:
		markRegNotInit(tmp)
	default:
		return nil
	}
	return tmp
}

// xregValue is bpf_xreg_value.
func (e *env) xregValue(f *funcState, xregno int, tmp *regState) *regState {
	if xregno < ebpf.NumRegs {
		return &f.regs[xregno]
	}
	if xregno < maxExtReg {
		return nil
	}
	return e.slotValue(f, xregno-maxExtReg, tmp)
}

// hashTypeEqual is whether hash_type hashes a and b alike.
func hashTypeEqual(a, b *regState) bool {
	if typeIsPktPointer(a.typ) || baseType(a.typ) == ptrToArena ||
		typeIsPktPointer(b.typ) || baseType(b.typ) == ptrToArena {
		return a.typ == b.typ
	}
	return regObjectEqual(a, b)
}

// apartXregsEqual is the hash of bpf_hash_apart_xregs: states with another
// type or object in the type_apart xregs stay apart. consts (a peeled trip):
// so do states with another constant in a type_apart or control_deps xreg.
func (e *env) apartXregsEqual(a, b *verifierState, consts bool) bool {
	if e.prec == nil || !e.prec.have {
		return true
	}
	for fr := uint32(0); fr <= a.curframe; fr++ {
		fa, fb := a.frame[fr], b.frame[fr]
		m := e.prec.typeApart[a.insnIdx]
		if consts {
			m.or(&e.prec.control[a.insnIdx])
		}
		n := maxExtReg + max(len(fa.stack), len(fb.stack))
		bitsN := maskWords * 64
		for x := 0; x < min(n, bitsN); x++ {
			if !m.has(x) {
				continue
			}
			var ta, tb regState
			ra, rb := e.xregValue(fa, x, &ta), e.xregValue(fb, x, &tb)
			e.addCost(2, costXreg)
			if consts {
				ca := ra != nil && ra.varOff.Mask == 0
				cb := rb != nil && rb.varOff.Mask == 0
				if ca != cb || (ca && ra.varOff.Value != rb.varOff.Value) {
					return false
				}
			}
			na := ra != nil && ra.typ != scalarValue
			nb := rb != nil && rb.typ != scalarValue
			if na != nb || (na && !hashTypeEqual(ra, rb)) {
				return false
			}
		}
	}
	return true
}

// The flags of compare_values.
const (
	cmpNew = 1 << iota // the new state has what the old one does not have
	cmpOld
	cmpDisjoint
	cmpGap // the join has what is in neither
	cmpType
	cmpAll = cmpNew | cmpOld | cmpDisjoint | cmpGap | cmpType
)

// hasGap is has_gap: 0 and 3 have no gap, the join is 0..3 step 3. Most
// accesses ignore the step.
func hasGap(a, b *regState, in64, in32 bool) bool {
	join := a.scalar
	scalarUnion(&join, &b.scalar)
	if a.typ != scalarValue || (a.r64.size != 0 && a.step != join.step) ||
		(b.r64.size != 0 && b.step != join.step) {
		join.step = 1
	}
	size := a.r64.size + b.r64.size + uint64(join.step)
	return (in64 && size > a.r64.size && join.r64.size > size) ||
		(in32 && uint64(join.r32.size) > uint64(a.r32.size)+uint64(b.r32.size)+uint64(join.step))
}

// pktDistanceDiffers is pkt_distance_differs: two packet pointers that share
// an id and differ in distance get two ids in the join, see join_pkt_id().
func (e *env) pktDistanceDiffers(a, b *regState) bool {
	pair := pktPair{old: a.id, cur: b.id, delta: b.r64.base - a.r64.base}
	if !typeIsPktPointer(a.typ) || (a.id == 0 && b.id == 0) {
		return false
	}
	e.addCost(uint64(len(e.pktPairs)), costScan)
	for _, p := range e.pktPairs {
		if p.old == pair.old && p.cur == pair.cur {
			return p.delta != pair.delta
		}
	}
	e.pktPairs = append(e.pktPairs, pair)
	return false
}

// compareValues is compare_values.
func (e *env) compareValues(a, b *regState) uint32 {
	e.addCost(1, costXreg)
	if !e.sameTypeAndObject(a, b) {
		switch {
		case a.typ == notInit:
			return cmpOld
		case b.typ == notInit:
			return cmpNew
		case regObjectEqual(a, b):
			return cmpAll &^ cmpType
		}
		return cmpAll
	}
	if a.typ == notInit || baseType(a.typ) == ptrToArena {
		return 0
	}
	var pktFlags uint32
	if typeIsPktPointer(a.typ) {
		if (a.id != 0 && b.id != 0 && a.id != b.id) || (a.rng != b.rng && min(a.rng, b.rng) < 0) {
			return cmpAll
		}
		leftA, leftB := int64(math.MinInt32), int64(math.MinInt32)
		if a.rng != 0 {
			leftA = pktBytesLeft(a)
		}
		if b.rng != 0 {
			leftB = pktBytesLeft(b)
		}
		switch {
		case leftB < leftA:
			pktFlags = cmpNew
		case leftB > leftA:
			pktFlags = cmpOld
		}
	}
	if e.pktDistanceDiffers(a, b) {
		pktFlags = cmpNew | cmpOld | cmpGap
	}
	if scalarEqual(&a.scalar, &b.scalar) {
		return pktFlags
	}
	var flags uint32
	if !scalarSubsumesReg(a, b) {
		flags |= cmpNew
	}
	if !scalarSubsumesReg(b, a) {
		flags |= cmpOld
	}
	if pktFlags != 0 && flags&^pktFlags != 0 {
		flags |= cmpGap
	}
	flags |= pktFlags
	disjoint64 := cnum64Intersect(a.r64, b.r64).isEmpty()
	disjoint32 := cnum32Intersect(a.r32, b.r32).isEmpty()
	if disjoint64 || disjoint32 ||
		(a.varOff.Value^b.varOff.Value)&^(a.varOff.Mask|b.varOff.Mask) != 0 {
		flags |= cmpDisjoint
	}
	if (disjoint64 || disjoint32) && hasGap(a, b, disjoint64, disjoint32) {
		flags |= cmpGap
	}
	return flags
}

// stateCmp is struct state_cmp.
type stateCmp struct {
	tmp                [2]regState
	all, dataDeps, cnt uint32
	disjointXregno     int // an xreg of data_deps, plus one
	disjointApart      uint32
}

func noteCmp(c *stateCmp, flags uint32, dataDep, value bool) {
	if value {
		if flags == 0 {
			return
		}
	} else if flags&cmpType == 0 {
		return
	}
	c.all |= flags
	if dataDep || !value {
		c.dataDeps |= flags
	}
	c.cnt++
}

// compareSlots is compare_slots.
func (e *env) compareSlots(c *stateCmp, fa, fb *funcState, spi int) uint32 {
	same := spi < len(fa.stack) && spi < len(fb.stack) && fa.stack[spi].slotType == fb.stack[spi].slotType
	// bytes and no value
	if same && !fa.stack[spi].isSpilledReg() && !fa.stack[spi].slotIsHeld() {
		return 0
	}
	a := e.slotValue(fa, spi, &c.tmp[0])
	b := e.slotValue(fb, spi, &c.tmp[1])
	if a == nil || b == nil {
		if same {
			return 0
		}
		return cmpAll
	}
	flags := e.compareValues(a, b)
	// the join has the bytes and no value
	if !same && (flags&cmpNew != 0 || a != &c.tmp[0]) && (flags&cmpOld != 0 || b != &c.tmp[1]) {
		return cmpAll
	}
	return flags
}

// compareStates is bpf_compare_states: what differs in the deps, or in the
// masks only (nil: the deps). The ivs of ivLoop have no gaps.
func (e *env) compareStates(old, new *verifierState, only *[]xmask, ivLoop *loop, c *stateCmp) {
	*c = stateCmp{}
	e.pktPairs = e.pktPairs[:0]
	p := e.prec
	if p == nil || !p.have {
		return
	}
	for fr := uint32(0); fr <= old.curframe; fr++ {
		fa, fb := old.frame[fr], new.frame[fr]
		idx := old.insnIdx
		dis := p.disjointApart[idx]
		ctl, typ, dat := p.control, p.typeApart, p.data
		if only != nil {
			ctl, typ, dat = *only, *only, *only
		}
		deps, all, dataDeps := ctl[idx], typ[idx], dat[idx]
		n := min(maskWords*64, maxExtReg+max(len(fa.stack), len(fb.stack)))
		dataDeps = dataDeps.below(n)
		deps, all = deps.below(n), all.below(n)
		all.or(&deps)
		deps.or(&dataDeps)
		e.addCost(uint64(4+all.weight()), costCopy)
		// r1 == r6 in one state only: two xregs differ, count both
		var jf uint32
		if e.equationsJoinForgets(old, new, fr, &dataDeps, &deps, n) {
			jf |= cmpNew
		}
		if e.equationsJoinForgets(new, old, fr, &dataDeps, &deps, n) {
			jf |= cmpOld
		}
		noteCmp(c, jf, true, true)
		noteCmp(c, jf, true, true)
		for x := 0; x < n; x++ {
			if !all.has(x) {
				continue
			}
			var flags uint32
			switch {
			case x < ebpf.NumRegs:
				flags = e.compareValues(&fa.regs[x], &fb.regs[x])
			case x < maxExtReg:
				continue
			default:
				flags = e.compareSlots(c, fa, fb, x-maxExtReg)
			}
			if ivLoop != nil && fr == old.curframe && flags&cmpType == 0 &&
				ivLoop.linearXregs.has(x) && !ivLoop.nonlinearXregs.has(x) {
				flags &^= cmpDisjoint | cmpGap
			}
			noteCmp(c, flags, dataDeps.has(x), deps.has(x))
			if fr == old.curframe && flags&cmpDisjoint != 0 && dataDeps.has(x) && c.disjointXregno == 0 {
				c.disjointXregno = x + 1
			}
			if dis.has(x) {
				c.disjointApart |= flags
			}
		}
	}
}

// The kinds of join point, enum bpf_join_point.
type joinPoint int

const (
	joinPointPlain  joinPoint = iota // BPF_JOIN_POINT
	joinPointHeader                  // BPF_JOIN_POINT_HEADER: new came back to the header of the loop of entry
)

// inDisjointApartLoop is in_disjoint_apart_loop.
func inDisjointApartLoop(st *verifierState) bool {
	for _, f := range st.frame {
		for i := range f.loopStack {
			l := f.loopStack[i].loop
			if l.disjointApart && l.partitionIsActive() {
				return true
			}
		}
	}
	return false
}

// hasBudget is bpf_loop_has_budget.
func (l *loop) hasBudget() bool { return l.thisPass.cost <= l.budget }

// partitionIsActive is bpf_loop_partition_is_active: a partition for a loop
// ends when a state that it kept apart is unproven.
func (l *loop) partitionIsActive() bool {
	return l.hasBudget() && !(l.partitioned && l.thisPass.hasUnproven)
}

// mustKeepApart is bpf_must_keep_apart, the join rule. Two states at one insn
// have the same join_key.
//
//	what differs               action
//	data dep and control dep   keep apart
//	two data deps              keep apart
//	one data dep, with a gap   keep apart   (0..1 and 100)
//	one data dep, no gap       join         (0..7 and 8..9, 0 and 3),
//	                                        apart after keep_disjoint_apart()
//	control deps only          join
//	other regs only            join
//
// joinPointHeader: new came back to the header of the loop of entry. Only a
// type or an object keeps the states apart, unless the loop is partitioned. An
// imprecise join makes the loop a suspect.
func (e *env) mustKeepApart(old, new *verifierState, kind joinPoint, entry *loopStackEntry) bool {
	p := e.prec
	if p == nil || !p.have {
		return false
	}
	disjointApart := inDisjointApartLoop(new)
	var ivLoop *loop
	if disjointApart && entry != nil && kind == joinPointHeader {
		ivLoop = entry.loop
	}
	var c stateCmp
	e.compareStates(old, new, nil, ivLoop, &c)
	if c.dataDeps&cmpDisjoint != 0 && disjointApart {
		return true
	}
	keep := c.dataDeps&cmpGap != 0 || c.disjointApart&cmpDisjoint != 0 ||
		(c.dataDeps != 0 && c.cnt > 1 && c.all&cmpNew != 0 && c.all&cmpOld != 0)
	dbgf("      keepApart pass=%d insn=%d kind=%d entry=%v peeled=%v keep=%v dataDeps=%x all=%x cnt=%d old=%d new=%d", e.pass, new.insnIdx, kind, entry != nil, entry != nil && entry.peeled, keep, c.dataDeps, c.all, c.cnt, old.insnIdx, new.insnIdx)
	p.thisPass.disjointJoined = p.thisPass.disjointJoined || (!keep && c.dataDeps&cmpDisjoint != 0)
	if keep && p.apartXregno[new.insnIdx] == 0 {
		p.apartXregno[new.insnIdx] = uint16(c.disjointXregno)
	}
	if keep && (kind == joinPointPlain || c.all&cmpType != 0) {
		return true
	}
	if entry == nil {
		return false
	}
	l := entry.loop
	if keep && entry.peeled && l.peeledApart && l.partitionIsActive() {
		return true
	}
	if (entry.peeled && keep) || (!entry.peeled && c.dataDeps&cmpNew != 0) {
		new.suspectLoops |= l.suspectBit
	}
	l.peeledJoined = l.peeledJoined || (entry.peeled && keep)
	return false
}

// badAddress is bad_address: the access at idx is unproven because of its
// address, whatever it loads or stores.
func (e *env) badAddress(st *verifierState, idx int) bool {
	f := st.curFunc()
	in := &e.raw[idx]
	class := in.Code & 7
	dst, src := in.Registers&0xf, in.Registers>>4
	if src >= ebpf.NumRegs || dst >= ebpf.NumRegs ||
		(class != ebpf.ClassLDX && class != ebpf.ClassST &&
			(class != ebpf.ClassSTX || f.regs[src].typ != scalarValue)) {
		return false
	}
	base := &f.regs[dst]
	if class == ebpf.ClassLDX {
		base = &f.regs[src]
	}
	if base.typ != ptrToStack {
		return base.varOff.Mask != 0
	}
	return base.r64.smin() < -int64(stackLimit)-int64(in.Offset) ||
		base.r64.smax() > -int64(in.Offset)-int64(sizeBytes(in.Code))
}

// noteUnprovenInsn is bpf_note_unproven_insn: the insn at idx is unproven in
// st.
func (e *env) noteUnprovenInsn(st *verifierState, idx int) {
	p := e.prec
	for _, f := range st.frame {
		for i := range f.loopStack {
			en := &f.loopStack[i]
			if (en.peeled || en.loop.disjointApart) && st.suspectLoops&^en.loop.suspectBit == 0 {
				en.loop.thisPass.hasUnproven = true
			}
		}
	}
	// peeling comes first: it helps only for the suspect loops of this state
	if !p.thisPass.unproven[idx] {
		p.thisPass.unproven[idx] = true
		if p.lastUnproven[idx] {
			p.lastUnprovenLeft--
		}
		p.thisPass.suspectLoops |= st.suspectLoops
		if idx == e.errInsn {
			p.thisPass.firstSuspectLoops |= st.suspectLoops
		}
	}
	if !e.badAddress(st, idx) {
		p.badValue[idx] = true
	}
	p.errInsns[idx] = true
	regs := &st.curFunc().regs
	for i := 0; i < ebpf.RegFP; i++ {
		r := &regs[i]
		// the insn can need what the join of two maps forgot
		if e.useRegs[idx]&(1<<i) != 0 && !p.badReadDone[idx] &&
			(r.typ == notInit || (e.joinedMem && baseType(r.typ) == ptrToMem && e.plainMemSize(r) != 0)) {
			p.thisPass.badRead[idx] = true
		}
	}
}

// noteReadsFromUnproven is bpf_note_reads_from_unproven.
func (e *env) noteReadsFromUnproven(idx int) {
	e.prec.thisPass.badRead[idx] = true
	e.prec.errInsns[idx] = true
}

// suspectLoopsOfInsn is suspect_loops_of_insn.
func (e *env) suspectLoopsOfInsn(idx int) {
	e.prec.thisPass.suspectLoops |= e.suspectAux[idx]
	if e.err == nil {
		e.prec.thisPass.firstSuspectLoops |= e.suspectAux[idx]
	}
}

// insnIsUnproven is bpf_insn_is_unproven.
func (e *env) insnIsUnproven() bool {
	return !e.pathSensitive && e.prec.thisPass.unproven[e.insnIdx]
}

// sameInsnsUnproven is bpf_same_insns_unproven: all unproven insns of the
// last pass are unproven again, so the pass can stop.
func (e *env) sameInsnsUnproven() bool {
	p := e.prec
	return e.forLog || (p.lastUnprovenLeft == 1 && p.lastUnproven[e.insnIdx] && !p.thisPass.unproven[e.insnIdx])
}

// computeInsnDeps is compute_insn_deps for one function without calls: what
// the insn at idx needs before it. in has what is needed after it.
func (e *env) computeInsnDeps(idx int, isSeed bool, in *xmask) {
	p := e.prec
	in2 := &e.raw[idx]
	use, def := e.useRegs[idx], e.defRegs[idx]
	class := in2.Code & 7
	call := class == ebpf.ClassJMP && in2.Code&0xf0 == ebpf.OpCALL
	mayWrite, mayRead := slotsToXregs(e.mayWrite[idx]), slotsToXregs(e.mayRead[idx])
	stores := in.intersects(&mayWrite)
	defMask := uint64(def) & xregRegs
	if in[0]&defMask != 0 || stores {
		p.controlled[idx] = true
	}
	// what a helper stores is not known, whatever it reads
	reads := in[0]&defMask != 0 || (stores && !call)
	loads := reads || p.badValue[idx] || !(p.lastPass.unproven[idx] || p.lastPass.badRead[idx])
	if !loads && class == ebpf.ClassSTX {
		use = 1 << (in2.Registers & 0xf)
	}
	reads = reads || isSeed
	in[0] &^= defMask
	live := slotsToXregs(e.liveStack[idx])
	live[0] |= 1<<maxExtReg - 1
	in.and(&live)
	// the address and the size decide if a helper keeps a slot
	if call && in.intersects(&mayWrite) {
		in[0] |= uint64(use) & (uint64(e.stackPtrs[idx]) | uint64(e.stackPtrs[idx])<<1)
	}
	if reads {
		in[0] |= uint64(use) & xregRegs
	}
	if reads && loads {
		in.or(&mayRead)
	}
}

// computeDeps is bpf_compute_deps: a backward slice, the same backward
// analysis as liveness, from other seeds.
//
//	liveness:      start from the reads of ALL insns
//	data_deps:     start from the reads of the unproven insn
//	control_deps:  start from the reads of the jumps that can skip the unproven insn
//
// controlled gets the insns that write an xreg of masks, for
// addTransitiveDeps().
func (e *env) computeDeps(masks []xmask, seeds bitset) error {
	p := e.prec
	for i := range masks {
		masks[i] = xmask{}
	}
	p.controlled.clear()
	order := append([]int(nil), e.postorder...)
	if e.exitIdx >= 0 {
		// it can be dead code, see unwind_frame()
		order = append(order, e.exitIdx)
	}
	for changed := true; changed; {
		changed = false
		if err := e.addCostAndCheck(uint64(len(masks)*maskWords+len(e.raw)), costXreg); err != nil {
			return err
		}
		for _, idx := range order {
			var in xmask
			for _, t := range e.insnSuccessors(idx) {
				if t < len(masks) {
					in.or(&masks[t])
				}
			}
			e.computeInsnDeps(idx, seeds[idx], &in)
			if idx == e.fp.loopCarriedAt {
				in.or(&e.fp.loopCarried)
			}
			if !in.subsetOf(&masks[idx]) {
				changed = true
				masks[idx].or(&in)
			}
		}
	}
	return nil
}

// block is struct block.
type block struct {
	first, last int
	// last leaves that loop to out. It is the outermost one, -1 if none.
	header, out int
}

// findBlocks is find_blocks: the basic blocks in post order.
func (e *env) findBlocks(first []int) []block {
	var blocks []block
	for i := range e.raw {
		switch {
		case e.flow.bbStarts[i]:
			first[i] = i
		case i > 0:
			first[i] = first[i-1]
		}
	}
	for _, n := range e.postorder {
		succ := e.insnSuccessors(n)
		if len(succ) == 1 && !e.flow.bbStarts[succ[0]] {
			continue
		}
		b := block{first: first[n], last: n, header: -1, out: -1}
		for _, s := range succ {
			t := e.loopAtIndex(s)
			for h := e.loopAtIndex(n); h >= 0 && h != t && !e.isNestedLoop(t, h); h = e.loopHeader[h] {
				b.header, b.out = h, s
			}
		}
		blocks = append(blocks, b)
	}
	return blocks
}

// findControlSeeds is find_control_seeds: the jumps that can skip one of
// controlled. One edge leads to the insn, another does not. A back edge leads
// to nothing, so 'continue' skips. The edge that stays in a loop leads to all
// that the header leads to, so 'break' skips too.
func (e *env) findControlSeeds() error {
	p := e.prec
	n := len(e.raw)
	first := make([]int, n)
	blocks := e.findBlocks(first)
	e.addCost(uint64(n), costXreg)
	leads := make([]uint64, n)
	p.controlled.andNot(p.controlledDone)
	p.controlledDone.or(p.controlled)
	idx := 0
	for {
		for idx < n && !p.controlled[idx] {
			idx++
		}
		if idx >= n {
			return nil
		}
		for _, b := range blocks {
			leads[b.first] = 0
		}
		for bit := 0; bit < 64 && idx < n; bit++ {
			leads[first[idx]] = 1 << bit
			// the other insns of the basic block have the same control seeds
			for idx++; idx < n && !e.flow.bbStarts[idx]; idx++ {
			}
			for idx < n && !p.controlled[idx] {
				idx++
			}
		}
		for _, b := range blocks {
			succ := e.insnSuccessors(b.last)
			e.addCost(uint64(len(succ)), costCopy)
			var any uint64
			all := ^uint64(0)
			for _, s := range succ {
				any |= leads[s]
				all &= leads[s]
			}
			if len(succ) > 1 && any != all {
				p.controlSeeds[b.last] = true
			}
			leads[b.first] |= any
		}
		for _, b := range blocks {
			if b.out >= 0 && leads[b.header]&^leads[b.out] != 0 {
				p.controlSeeds[b.last] = true
			}
		}
		if err := e.addCostAndCheck(uint64(len(blocks)), costXreg); err != nil {
			return err
		}
	}
}

// addMasks is add_masks: to |= from, true if that adds.
func addMasks(to, from []xmask) bool {
	more := false
	for i := range to {
		if !from[i].subsetOf(&to[i]) {
			more = true
		}
		to[i].or(&from[i])
	}
	return more
}

// addControlDeps is add_control_deps: the control_deps of controlled. Returns
// 1 if there is more in the deps.
func (e *env) addControlDeps() (int, error) {
	p := e.prec
	if err := e.findControlSeeds(); err != nil {
		return 0, err
	}
	if err := e.computeDeps(p.newControl, p.controlSeeds); err != nil {
		return 0, err
	}
	more := addMasks(p.data, p.newData)
	more = addMasks(p.control, p.newControl) || more
	more = addMasks(p.typeApart, p.newData) || more
	return b2i(more), nil
}

// computeDepsOfUnproven is compute_deps_of_unproven.
func (e *env) computeDepsOfUnproven() (int, error) {
	p := e.prec
	if err := e.computeDeps(p.newData, p.lastPass.unproven); err != nil {
		return 0, err
	}
	// the insns that write data_deps wait for add_transitive_deps()
	copy(p.defInsns, p.controlled)
	p.controlledDone.clear()
	p.controlSeeds.clear()
	copy(p.controlled, p.lastPass.unproven)
	return e.addControlDeps()
}

// addDeps is add_deps: an unreadable xreg needs one type and object,
// whatever the numbers are. Try that first.
func (e *env) addDeps() (int, error) {
	p := e.prec
	more := false
	if !p.lastPass.badRead.empty() {
		if err := e.computeDeps(p.newData, p.lastPass.badRead); err != nil {
			return 0, err
		}
		more = addMasks(p.typeApart, p.newData)
	}
	if more {
		p.lastPass.unproven.andNot(p.lastPass.badRead)
	}
	p.badReadDone.or(p.lastPass.badRead)
	ret, err := e.computeDepsOfUnproven()
	for i := range p.kept.data {
		keepNew(&p.kept, &p.maskSet, &p.undo, i)
	}
	p.earlierUnproven.or(p.lastPass.unproven)
	if err != nil {
		return 0, err
	}
	return ret | b2i(more), nil
}

// keepNew is kept |= data_deps & ~undo, of the five masks, at insn i.
func keepNew(kept, cur, undo *maskSet, i int) {
	for _, t := range [][3]*[]xmask{{&kept.data, &cur.data, &undo.data},
		{&kept.control, &cur.control, &undo.control},
		{&kept.disjointApart, &cur.disjointApart, &undo.disjointApart},
		{&kept.typeApart, &cur.typeApart, &undo.typeApart}} {
		m := (*t[1])[i]
		m.andNot(&(*t[2])[i])
		(*t[0])[i].or(&m)
	}
}

// addTransitiveDeps is add_transitive_deps: the jumps that decide which value
// an xreg of data_deps has.
func (e *env) addTransitiveDeps() (int, error) {
	p := e.prec
	ret, err := e.computeDepsOfUnproven()
	for err == nil {
		cnt := p.controlSeeds.weight()
		addMasks(p.newData, p.newControl)
		p.controlled.or(p.defInsns)
		p.controlled.or(p.controlSeeds)
		ret, err = e.addControlDeps()
		if p.controlSeeds.weight() == cnt {
			break
		}
	}
	return ret, err
}

// keepDisjointApart is keep_disjoint_apart.
func (e *env) keepDisjointApart() (int, error) {
	p := e.prec
	return b2i(p.lastPass.disjointJoined && addMasks(p.disjointApart, p.newData)), nil
}

// partitionLoop is partition_loop: loop is a suspect. Returns false if kind
// adds nothing.
func partitionLoop(l *loop, kind int) bool {
	open := l.lastPass.hasLeftover || l.lastPass.peelPruned || (l.budget != 0 && l.lastPass.cost > l.budget)
	switch kind {
	case partitionPeel:
		// the first trip is often different from the other trips
		l.maxPeelCnt = 1
		if l.peelCnt != 0 || l.exitTrip != 0 {
			l.maxPeelCnt = math.MaxUint32
		}
	case partitionPeelMore:
		l.maxPeelCnt = uint32(min(max(4*uint64(l.peelCnt), 1), math.MaxUint32))
		l.noPeelPrune = l.noPeelPrune || l.lastPass.peelPruned
	case partitionPeeledApart:
		open = !l.peeledApart && l.peeledJoined
		l.peeledApart = true
		l.maxPeelCnt = math.MaxUint32
	case partitionLoopDisjointApart:
		open = !l.disjointApart && (l.lastPass.hasLeftover || l.peelCnt > 1)
		l.peelCnt = min(l.peelCnt, 1)
		l.disjointApart = true
		l.maxPeelCnt = 0
	}
	return open
}

// partitionSuspectLoops is partition_suspect_loops: the suspect loops divide
// half of the budget. If the cost to peel all trips is known, the loop gets
// that, or it waits.
func (e *env) partitionSuspectLoops() (int, error) {
	p := e.prec
	var cnt uint64
	var bitsSet uint64
	more := 0
	dbgf("    partitionSuspectLoops by=%b last.suspect=%x first=%x budget=%d", p.partitionedBy, p.lastPass.suspectLoops, p.lastPass.firstSuspectLoops, p.budget)
	for _, l := range p.loops {
		defer func(l *loop) {
			dbgf("    loop %d bit=%x partitioned=%v tried=%b peelCnt=%d maxPeel=%d exitTrip=%d budget=%d last.hasLeftover=%v last.peelPruned=%v last.cost=%d", l.header, l.suspectBit, l.partitioned, l.tried, l.peelCnt, l.maxPeelCnt, l.exitTrip, l.budget, l.lastPass.hasLeftover, l.lastPass.peelPruned, l.lastPass.cost)
		}(l)
		l.partitioned = p.lastPass.suspectLoops&l.suspectBit != 0 &&
			l.tried&p.partitionedBy == 0 &&
			partitionLoop(l, bits.TrailingZeros16(p.partitionedBy))
		if !l.partitioned {
			l.loopPrecision = l.undo
		}
		if l.partitioned {
			cnt++
			bitsSet |= l.suspectBit
		}
	}
	budget := p.budget / 2 / max(cnt, 1)
	for _, l := range p.loops {
		if !l.partitioned {
			continue
		}
		l.budget = max(l.budget, budget)
		if p.partitionedBy == 1<<partitionPeel && l.maxPeelCnt > 1 {
			l.budget = max(l.budget, l.fullPeelCost)
		}
		if l.loopPrecision == l.undo || l.budget > 2*p.budget {
			l.tried |= p.partitionedBy | 1<<partitionTooCostly
		}
		l.partitioned = bitsSet&p.lastPass.firstSuspectLoops != 0 && l.tried&p.partitionedBy == 0
		if !l.partitioned {
			l.loopPrecision = l.undo
		}
		if l.partitioned {
			p.budgetLeft += l.budget - budget
			l.changed = true
			more = 1
		}
	}
	return more, nil
}

// partitionBy is partition_by.
func (e *env) partitionBy(i int) (int, error) {
	switch i {
	case partitionAddDeps:
		return e.addDeps()
	case partitionPeel, partitionPeeledApart, partitionLoopDisjointApart, partitionPeelMore:
		return e.partitionSuspectLoops()
	case partitionTransitiveDeps:
		return e.addTransitiveDeps()
	case partitionDisjointApart:
		return e.keepDisjointApart()
	}
	return 0, nil // PARTITION_IN_FRAMES: no calls
}

// allocMasks is alloc_masks.
func (e *env) allocMasks() error {
	p := e.prec
	n := len(e.raw)
	bytes := uint64(4*3*n*maskWords*8) + uint64(5*n*2)
	e.mem += bytes
	if err := e.checkLimits(); err != nil {
		e.mem -= bytes
		return err
	}
	p.maskSet = newMaskSet(n)
	p.undo = newMaskSet(n)
	p.kept = newMaskSet(n)
	p.newData = make([]xmask, n)
	p.newControl = make([]xmask, n)
	p.have = true
	return nil
}

// precisionBudget is bpf_precision_budget; passMaxCostOf is bpf_pass_max_cost.
func (e *env) passMaxCostOf() uint64 {
	return e.cost + e.prec.passCost + e.prec.budgetLeft
}

func (e *env) precisionFirstBudget() uint64 { return max(2*e.prec.passCost, minBudget) }

// keepPrecision is keep_precision. keep: the partition helped, keep the
// precision. Else undo all since the last keep. If a partition was too costly
// for a loop, a later one is a second choice. It stays only until the budget
// grows.
func (p *precision) keepPrecision(keep bool) {
	var second uint16
	for _, l := range p.loops {
		if keep {
			second |= l.tried & (1 << partitionTooCostly)
		}
	}
	p.tooCostly = 0
	for _, l := range p.loops {
		l.tried &= second
	}
	if second != 0 {
		return
	}
	if keep {
		p.kept.copyFrom(&p.maskSet)
	} else {
		p.maskSet.copyFrom(&p.kept)
	}
	for _, l := range p.loops {
		if keep {
			l.kept = l.loopPrecision
			l.fullPeelCost = 0
		}
		l.changed = l.changed || l.loopPrecision != l.kept
		l.loopPrecision = l.kept
	}
}

// partitionNext is partition_next: the first partition that adds something.
// If all others are too costly, start again. Returns 1 if the next pass has a
// new partition, barrier or budget, else 0 or an error.
func (e *env) partitionNext() (int, error) {
	p := e.prec
	p.budgetLeft = p.budget
	p.undo.copyFrom(&p.maskSet)
	for _, l := range p.loops {
		l.undo = l.loopPrecision
		l.partitioned = false
	}
	for i := 0; i < numPartitions; i++ {
		p.partitionedBy = 1 << i
		var ret int
		var err error
		if p.tooCostly&p.partitionedBy == 0 {
			ret, err = e.partitionBy(i)
			if err != nil {
				return 0, err
			}
		}
		if ret == 0 {
			ret = b2i(p.newNospec)
		}
		if ret != 0 {
			return ret, nil
		}
	}
	wait := p.tooCostly != 0 || p.lastPass.callsJoined
	for _, l := range p.loops {
		if p.lastPass.firstSuspectLoops&l.suspectBit != 0 && l.tried&(1<<partitionTooCostly) != 0 {
			wait = true
		}
	}
	p.partitionedBy = 0
	wait = wait && p.budget < e.maxCost-e.cost
	p.budget = min(4*p.budget, e.maxCost-e.cost)
	p.budgetLeft = p.budget
	p.budgetGrew = true
	e.fp.due = true
	return b2i(wait), nil
}

// undoLoop is undo_loop.
func (p *precision) undoLoop(l *loop) {
	l.loopPrecision = l.undo
	l.tried |= 1 << partitionTooCostly
	if !l.thisPass.starved {
		l.tried |= p.partitionedBy
	}
	if p.partitionedBy == 1<<partitionPeel && l.thisPass.peeledCnt > 1 &&
		l.disjointApart == l.kept.disjointApart {
		l.fullPeelCost = l.thisPass.cost * 9 / 8 / uint64(l.thisPass.peeledCnt-1) *
			min(l.exitTrip, math.MaxUint32)
	}
	l.changed = true
}

// partitionHelped is partition_helped: the first unproven insn of the last
// pass has no error now, and no old error came back. A pass that is over its
// budget possibly did not get to that insn.
func (e *env) partitionHelped() bool {
	p := e.prec
	return p.firstUnprovenInsn < len(e.raw) && !p.thisPass.unproven[p.firstUnprovenInsn] &&
		(!p.earlierUnproven[e.errInsn] || (p.lastUnproven[e.errInsn] && !p.thisPass.overBudget))
}

// undoPrecision is bpf_undo_precision: if the pass is over its budget, undo
// the last partition. Returns as partitionNext().
func (e *env) undoPrecision() (int, error) {
	p := e.prec
	p.thisPass.overBudget = e.overLimit
	p.thisPass.callsJoined = e.callsJoined
	if !e.overLimit || e.cost > e.maxCost {
		return 0, nil
	}
	if p.partitionedBy <= 1<<partitionAddDeps ||
		(e.err != nil && (p.lastPass.overBudget || e.partitionHelped())) {
		e.overLimit = e.err == nil
		return 0, nil
	}
	e.overLimit = false
	p.liveTypesOver = false
	p.maskSet.copyFrom(&p.undo)
	overBudget, again := false, false
	for _, l := range p.loops {
		overBudget = overBudget || (l.partitioned && !l.hasBudget())
	}
	for _, l := range p.loops {
		if l.partitioned {
			p.undoLoop(l)
		}
		// if the old budget was enough, the pass possibly did not get to the loop
		if l.partitioned && overBudget && l.hasBudget() {
			l.tried &^= p.partitionedBy
		}
		// peeled_apart did not help. The partition can fit without it.
		if l.peeledApart && !l.kept.peeledApart {
			l.peeledApart = false
			l.tried |= 1<<partitionPeeledApart | 1<<partitionTooCostly
			l.changed, again = true, true
		}
	}
	by := bits.TrailingZeros16(p.partitionedBy)
	suspect := by == partitionPeel || by == partitionPeeledApart ||
		by == partitionLoopDisjointApart || by == partitionPeelMore
	if !suspect && !again {
		p.tooCostly |= p.partitionedBy
	}
	return e.partitionNext()
}

// partitionMore is bpf_partition_more: keep more apart in the next pass. Take
// the first line that adds something:
//
//	ADD_DEPS             the deps of the unproven insns; for an unreadable xreg type_apart first
//	PEEL                 suspect loops: one trip, then as many as the budget pays for
//	PEELED_APART         suspect loops: the join rule holds at the start of a peeled trip
//	TRANSITIVE_DEPS      data_deps |= control_deps; add the jumps that can skip their writes
//	DISJOINT_APART       disjoint values in data_deps stay apart
//	LOOP_DISJOINT_APART  suspect loops: the same, also at the header of the leftover
//	PEEL_MORE            suspect loops: 4, 16, 64, ... trips for each state that enters
//
// All but ADD_DEPS can be undone: a partition that is over its part of the
// budget is undone and the next line is taken; if no line is left and one was
// too costly, the budget grows by 4 (keep_precision).
func (e *env) partitionMore() (int, error) {
	p := e.prec
	if !p.have {
		if err := e.allocMasks(); err != nil {
			return 0, err
		}
	}
	if !p.thisPass.unproven[e.errInsn] {
		e.errInsn = p.thisPass.unproven.first()
	}
	helped := e.partitionHelped()
	dbgf("  helped=%v firstUnproven=%d", helped, p.firstUnprovenInsn)
	for _, l := range p.loops {
		dbgf("  loop %d partitioned=%v hasBudget=%v starves=%v thisPass: peeled=%d cost=%d budget=%d maxPeel=%d peelCnt=%d", l.header, l.partitioned, l.hasBudget(), l.thisPass.starves, l.thisPass.peeledCnt, l.thisPass.cost, l.budget, l.maxPeelCnt, l.peelCnt)
	}
	undone := false
	for _, l := range p.loops {
		if l.partitioned && !helped && (!l.hasBudget() || l.thisPass.starves) {
			p.undoLoop(l)
			undone = true
			continue
		}
		// the next PARTITION_PEEL_MORE sets no_peel_prune
		if l.partitioned && l.thisPass.peeledCnt < l.maxPeelCnt &&
			!(p.partitionedBy == 1<<partitionPeelMore && l.thisPass.peelPruned) {
			l.tried |= p.partitionedBy
		}
		if l.maxPeelCnt != 0 && l.hasBudget() {
			l.peelCnt = max(l.peelCnt, l.thisPass.peeledCnt)
			l.maxPeelCnt = 0
			if !l.peeledApart && !l.disjointApart {
				l.budget = 0
			}
		}
		l.lastPass = l.thisPass
	}
	// what this pass found is not valid after the undo
	if undone {
		return e.partitionNext()
	}
	if !p.thisPass.overBudget {
		p.passCost = max(p.passCost, e.cost-p.startCost)
	}
	if p.partitionedBy <= 1<<partitionAddDeps {
		p.budget = max(p.budget, e.precisionFirstBudget())
	}
	p.thisPass, p.lastPass = p.lastPass, p.thisPass
	// only the unproven insns of this pass: no check failed at the other ones
	for i := range p.lastUnproven {
		p.lastUnproven[i] = p.lastPass.unproven[i] || p.lastPass.badRead[i]
	}
	p.errInsns.and(p.lastUnproven)
	copy(p.lastUnproven, p.lastPass.unproven)
	if helped {
		p.keepPrecision(true)
	}
	e.fp.due = e.fp.due || helped
	p.firstUnprovenInsn = e.errInsn
	return e.partitionNext()
}

// precisionNewPass is bpf_precision_new_pass.
func (e *env) precisionNewPass() {
	p := e.prec
	n := len(e.raw)
	p.thisPass.unproven.clear()
	p.thisPass.badRead.clear()
	p.thisPass.suspectLoops, p.thisPass.firstSuspectLoops = 0, 0
	p.thisPass.disjointJoined = false
	for i := range p.apartXregno {
		p.apartXregno[i] = 0
	}
	if p.have && (p.budgetGrew || e.forLog) {
		// the last error came before the last partition
		if e.forLog {
			for i := 0; i < n; i++ {
				m := p.kept.data[i]
				m.and(&p.undo.data[i])
				p.kept.data[i] = m
				m = p.kept.control[i]
				m.and(&p.undo.control[i])
				p.kept.control[i] = m
				m = p.kept.disjointApart[i]
				m.and(&p.undo.disjointApart[i])
				p.kept.disjointApart[i] = m
				m = p.kept.typeApart[i]
				m.and(&p.undo.typeApart[i])
				p.kept.typeApart[i] = m
			}
		}
		p.keepPrecision(false)
		p.partitionedBy, p.passCost = 0, 0
	}
	p.budgetGrew, p.newNospec = false, false
	// the pass for the log has to join where the last pass did
	p.joinLiveTypes = p.joinLiveTypes || (p.liveTypesOver && !e.forLog)
	p.liveTypesOver = p.joinLiveTypes
	p.startMem = e.mem
	p.startCost = e.cost
	p.lastUnprovenLeft = p.lastUnproven.weight()
	// ADD_DEPS has no alternative, so it has no limit of its own
	if p.partitionedBy > 1<<partitionAddDeps {
		e.passMaxCost = e.passMaxCostOf()
	}
}

// Thresholds of the constants of a loop (loops.c).

// thresholdsBelow is bpf_loop_thresholds_below: the number of constants of the
// loop that are below k.
func (l *loop) thresholdsBelow(k int64) int {
	lo, hi := 0, len(l.thresholds)
	for lo < hi {
		mid := lo + (hi-lo)/2
		if l.thresholds[mid] < k {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

// addInsnThresholds is add_insn_thresholds.
func (e *env) addInsnThresholds(l *loop, idx int) {
	in := &e.raw[idx]
	class, op := in.Code&7, in.Code&0xf0
	alu := class == ebpf.ClassALU || class == ebpf.ClassALU64
	cmp := (class == ebpf.ClassJMP || class == ebpf.ClassJMP32) && op != ebpf.OpJA &&
		op != ebpf.OpCALL && op != ebpf.OpEXIT
	add := func(k int64) { l.thresholds = append(l.thresholds, k) }
	if isLdimm64(in) && in.Registers>>4 == 0 {
		add(int64(uint32(in.Immediate)) | int64(e.raw[idx+1].Immediate)<<32)
		return
	}
	if class != ebpf.ClassST && !cmp && !alu {
		return
	}
	dst, src := in.Registers&0xf, in.Registers>>4
	if class != ebpf.ClassST && in.Code&0x08 == ebpf.SrcX {
		reg := dst
		if e.constRegMask[idx]&(1<<src) != 0 {
			reg = src
		}
		if cmp && e.constRegMask[idx]&(1<<reg) != 0 {
			add(int64(e.constRegVals[idx][reg]))
		}
		return
	}
	if !alu || (op != ebpf.OpADD && op != ebpf.OpSUB) {
		add(int64(in.Immediate))
		return
	}
	if in.Immediate != math.MinInt32 && e.stackPtrs[idx]&(1<<dst) == 0 {
		step := in.Immediate
		if op == ebpf.OpSUB {
			step = -step
		}
		l.maxStep = max(l.maxStep, step)
		l.minStep = min(l.minStep, step)
	}
}

// collectThresholds is bpf_loop_collect_thresholds: the constants in the body
// of the loop.
func (e *env) collectThresholds(l *loop) error {
	if len(l.thresholds) != 0 || l.nrInsns == 0 {
		return nil
	}
	if err := e.addCostAndCheck(uint64(l.nrInsns), costXreg); err != nil {
		return err
	}
	// the insns of a loop follow its header, see flow_compute_order()
	i := l.header
	for n := l.nrInsns; n > 0 && i >= 0 && i < len(e.raw); n-- {
		e.addInsnThresholds(l, i)
		i = e.flow.insnAfter[i]
	}
	l.thresholds = append(l.thresholds, 0)
	if err := e.addCostAndCheck(uint64(len(l.thresholds)*bits.Len(uint(len(l.thresholds)))), costCopy); err != nil {
		// only the pass ends, the next pass starts again
		l.thresholds = nil
		return err
	}
	sortInt64(l.thresholds)
	k := 1
	for i := 1; i < len(l.thresholds); i++ {
		if l.thresholds[i] != l.thresholds[k-1] {
			l.thresholds[k] = l.thresholds[i]
			k++
		}
	}
	l.thresholds = l.thresholds[:k]
	return nil
}

func sortInt64(a []int64) {
	// the sets are small
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// chargeLoops is charge_loops: the loops that keep the current state apart
// pay for the work since the last state, but not a loop that the state
// enters. A trip that is peeled on the budget of a loop belongs to that loop.
// Such trips can use up the budget of an inner loop.
func (e *env) chargeLoops(cost uint64) {
	st := e.curState
	var starved *loop
	for fr := int(st.curframe); e.pass != 0 && fr >= 0; fr-- {
		stack := st.frame[fr].loopStack
		for i := len(stack) - 1; i >= 0; i-- {
			en := &stack[i]
			if (en.peeled || en.loop.disjointApart) && (en.trip != 0 || en.loop.header != st.insnIdx) {
				en.loop.thisPass.cost += cost
			}
			if en.peeled && en.trip >= en.loop.peelCnt {
				if starved != nil && en.loop.partitioned {
					starved.thisPass.starved = true
					en.loop.thisPass.starves = true
				}
				return
			}
			if en.loop.partitioned && !en.loop.hasBudget() {
				starved = en.loop
			}
		}
	}
}

var _ = linuxerr.E2BIG
