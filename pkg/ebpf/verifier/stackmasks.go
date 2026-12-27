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

// Stack liveness: the part of kernel/bpf/liveness.c (Linux a79543c1) that
// computes, for each insn, the half-slots (4 bytes) of the stack that it may
// read, may fill, may write and must write, and from them the half-slots
// that are live before it: bpf_compute_subprog_arg_access (analyze_subprog,
// compute_subprog_args, arg_track_xfer, record_load_store_access,
// record_call_access), update_instance, compute_may_write_masks,
// bpf_stack_slot_alive and bpf_stack_slot_filled, for a program of one
// function (depth 0, one frame, no callees, no callbacks).
//
// Not ported: the frames of callers and callees (arg_track has no frame
// index, ARG_IMPRECISE is one bit), the stack arguments, and the sizes
// that bpf_helper_stack_access_bytes finds from const_reg_map_mask: a helper
// that gets a map key or value reads the largest key or value of all maps
// (the scan_all_maps path of the source). Memory of the tables is charged
// as the source does for at_stack_in only.

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
)

const (
	halfSize    = 4 // BPF_HALF_REG_SIZE, STACK_SLOT_SZ
	frameHalves = stackLimit / halfSize
	halfWords   = (frameHalves + 63) / 64

	trackRegs       = ebpf.NumRegs + 19 // MAX_AT_TRACK_REGS: MAX_BPF_REG + MAX_STACK_ARG_SLOTS
	maxArgOffsets   = 4                 // MAX_ARG_OFFSETS
	noSize          = 1<<32 - 1         // U32_MAX, an access of unknown size
	atomicLoadAcq   = 0x100             // BPF_LOAD_ACQ
	atomicStoreRel  = 0x110             // BPF_STORE_REL
	atomicCmpxchgOp = 0xf1              // BPF_CMPXCHG
)

// half is a set of half-slots: bit i is the 4 bytes at fp-4*(i+1).
type half [halfWords]uint64

func (h *half) has(i int) bool { return i >= 0 && i < frameHalves && h[i/64]&(1<<(i%64)) != 0 }

// setRange sets the half-slots lo to hi, inclusive; mark_stack_range clamps hi
// to the frame, and an empty range marks nothing.
func (h *half) setRange(lo, hi int) {
	hi = min(hi, frameHalves-1)
	for i := lo; i <= hi; i++ {
		h[i/64] |= 1 << (i % 64)
	}
}

func (h *half) or(o *half) {
	for i := range h {
		h[i] |= o[i]
	}
}

// slots is half_spis_to_slots: a slot is set if either of its halves is.
func (h *half) slots() (m uint64) {
	for i := 0; i < maxStackSlots; i++ {
		if h.has(2*i) || h.has(2*i+1) {
			m |= 1 << i
		}
	}
	return m
}

// The kinds of mask of struct frame_masks, as far as they are kept apart.
type frameMasks struct {
	mayRead, mustWrite, liveBefore, mayWrite, mayFill, fillBefore []half
}

// arg_track: frame is argNone, argUnvisited, argImprecise, or 0 (fp plus
// offsets). off has offCnt offsets for 1 to 4, offCnt 0 is any offset and
// offCnt -1 is "off[0] or more" (a lower bound).
type argTrack struct {
	off    [maxArgOffsets]int16
	frame  int8
	offCnt int8
}

const (
	argNone      = -1 // ARG_NONE
	argUnvisited = -2 // ARG_UNVISITED
	argImprecise = -3 // ARG_IMPRECISE
)

func argSingle(off int16) argTrack {
	return argTrack{frame: 0, offCnt: 1, off: [maxArgOffsets]int16{off}}
}

func (a *argTrack) visited() bool { return a.frame != argUnvisited }

// isFP is arg_is_fp.
func (a *argTrack) isFP() bool { return a.frame >= 0 || a.frame == argImprecise }

func absInt8(n int8) int {
	if n < 0 {
		return int(-n)
	}
	return int(n)
}

// argEq is arg_track_eq.
func argEq(a, b *argTrack) bool {
	if a.frame != b.frame {
		return false
	}
	if a.frame < 0 {
		return true
	}
	if a.offCnt != b.offCnt {
		return false
	}
	for i := 0; i < absInt8(a.offCnt); i++ {
		if a.off[i] != b.off[i] {
			return false
		}
	}
	return true
}

// argMergeOffsets is arg_merge_offsets: both have frame 0 and offCnt != 0, a
// is the old value.
func argMergeOffsets(a, b argTrack) argTrack {
	result := argTrack{frame: a.frame}
	lower := argSingle(min(a.off[0], b.off[0]))
	lower.offCnt = -1
	// a pointer that moves up in a loop keeps its lowest offset
	if a.offCnt < 0 {
		if a.off[0] <= b.off[0] {
			return a
		}
		return argTrack{frame: a.frame}
	}
	if b.offCnt < 0 {
		return lower
	}
	i, j, k := 0, 0, 0
	for i < int(a.offCnt) && j < int(b.offCnt) {
		var v int16
		if a.off[i] <= b.off[j] {
			v = a.off[i]
			i++
			if v == b.off[j] {
				j++
			}
		} else {
			v = b.off[j]
			j++
		}
		if k > 0 && result.off[k-1] == v {
			continue
		}
		if k >= maxArgOffsets {
			return lower
		}
		result.off[k] = v
		k++
	}
	for ; i < int(a.offCnt); i++ {
		if k >= maxArgOffsets {
			return lower
		}
		result.off[k] = a.off[i]
		k++
	}
	for ; j < int(b.offCnt); j++ {
		if k >= maxArgOffsets {
			return lower
		}
		result.off[k] = b.off[j]
		k++
	}
	result.offCnt = int8(k)
	return result
}

// argOrNone is arg_or_none: 'a' or a value that is not a pointer to stack. A
// single fp-N gets a fake fp+0, to keep stack_use and prevent stack_def.
func argOrNone(a argTrack) argTrack {
	if a.offCnt != 1 {
		return a
	}
	if a.off[0] == 0 {
		return argTrack{frame: a.frame}
	}
	return argMergeOffsets(a, argSingle(0))
}

// argJoin is __arg_track_join.
func argJoin(a, b argTrack) argTrack {
	if !b.visited() {
		return a
	}
	if !a.visited() {
		return b
	}
	if a.frame == b.frame && a.frame >= 0 {
		// both offset-imprecise: stay imprecise
		if a.offCnt == 0 || b.offCnt == 0 {
			return argTrack{frame: a.frame}
		}
		return argMergeOffsets(a, b)
	}
	switch {
	case a.frame == argNone && b.frame == argNone:
		return a
	case a.frame >= 0 && b.frame == argNone:
		return argOrNone(a)
	case b.frame >= 0 && a.frame == argNone:
		return argOrNone(b)
	}
	return argTrack{frame: argImprecise}
}

// argTrackAlu64 is arg_track_alu64.
func argTrackAlu64(dst, src *argTrack) {
	if dst.frame >= 0 && (src.frame == argNone || src.frame == dst.frame) {
		// rX += rY where rY is not arg derived, rX += rX
		dst.offCnt = 0
		return
	}
	if src.frame >= 0 && dst.frame == argNone {
		// the identity of rY leaks into rX
		dst.offCnt = 0
		dst.frame = src.frame
		return
	}
	if dst.frame == argNone && src.frame == argNone {
		return
	}
	*dst = argTrack{frame: argImprecise}
}

// argAdd is arg_add: true if off + delta does not fit.
func argAdd(off int16, delta int64, out *int16) bool {
	d := int16(delta)
	if int64(d) != delta {
		return true
	}
	sum := int32(off) + int32(d)
	*out = int16(sum)
	return int32(*out) != sum
}

// argPadd is arg_padd.
func argPadd(at *argTrack, delta int64) {
	if at.offCnt == 0 {
		return
	}
	for i := 0; i < absInt8(at.offCnt); i++ {
		var n int16
		if argAdd(at.off[i], delta, &n) {
			at.offCnt = 0
			return
		}
		at.off[i] = n
	}
}

// fpOffToSlot is fp_off_to_slot: -1 if out of range or not 8-byte aligned.
func fpOffToSlot(off int16) int {
	if off >= 0 || int(off) < -maxStackSlots*regSize || off%regSize != 0 {
		return -1
	}
	return int(-off)/regSize - 1
}

// A frame's analysis state at an insn: the registers and the spill slots.
type argState struct {
	regs  [trackRegs]argTrack
	slots [maxStackSlots]argTrack
}

var (
	argNoneVal      = argTrack{frame: argNone}
	argImpreciseVal = argTrack{frame: argImprecise}
)

// fillFromStack is fill_from_stack.
func fillFromStack(in *linux.EBPFInstruction, st *argState, reg int) argTrack {
	if reg == ebpf.RegFP {
		if slot := fpOffToSlot(in.Offset); slot >= 0 {
			return st.slots[slot]
		}
		return argImpreciseVal
	}
	cnt := st.regs[reg].offCnt
	if cnt == 0 {
		return argImpreciseVal
	}
	result := argNoneVal
	if cnt < 0 {
		i := int(st.regs[reg].off[0]) + int(in.Offset)
		if i < -maxStackSlots*regSize {
			return argImpreciseVal
		}
		for i = (-i+regSize-1)/regSize - 1; i >= 0; i-- {
			result = argJoin(result, st.slots[i])
		}
		return result
	}
	for i := 0; i < int(cnt); i++ {
		var fpOff int16
		if argAdd(st.regs[reg].off[i], int64(in.Offset), &fpOff) {
			return argImpreciseVal
		}
		// out of the frame, see recordStackAccessOff
		if fpOff >= 0 {
			continue
		}
		slot := fpOffToSlot(fpOff)
		if slot < 0 {
			return argImpreciseVal
		}
		result = argJoin(result, st.slots[slot])
	}
	return result
}

// spillToStack is spill_to_stack.
func spillToStack(in *linux.EBPFInstruction, st *argState, reg int, val *argTrack, sz int) {
	newVal := argNoneVal
	if sz == 8 {
		newVal = *val
	}
	if reg == ebpf.RegFP {
		if slot := fpOffToSlot(in.Offset); slot >= 0 {
			st.slots[slot] = newVal
		}
		return
	}
	cnt := st.regs[reg].offCnt
	if cnt <= 0 {
		for slot := range st.slots {
			st.slots[slot] = argJoin(st.slots[slot], newVal)
		}
		return
	}
	for i := 0; i < int(cnt); i++ {
		var fpOff int16
		if argAdd(st.regs[reg].off[i], int64(in.Offset), &fpOff) {
			continue
		}
		slot := fpOffToSlot(fpOff)
		if slot < 0 {
			continue
		}
		if cnt == 1 {
			st.slots[slot] = newVal
		} else {
			st.slots[slot] = argJoin(st.slots[slot], newVal)
		}
	}
}

// clearOverlappingStackSlots is clear_overlapping_stack_slots.
func clearOverlappingStackSlots(st *argState, off int, sz int, cnt int) {
	if cnt == 0 {
		for i := range st.slots {
			st.slots[i] = argJoin(st.slots[i], argNoneVal)
		}
		return
	}
	for i := range st.slots {
		start := -((i + 1) * regSize)
		end := start + regSize
		if start < off+sz && end > off {
			if cnt == 1 {
				st.slots[i] = argNoneVal
			} else {
				st.slots[i] = argJoin(st.slots[i], argNoneVal)
			}
		}
	}
}

// clearStackForAllOffs is clear_stack_for_all_offs.
func clearStackForAllOffs(in *linux.EBPFInstruction, st *argState, reg int, sz int) {
	if reg == ebpf.RegFP {
		clearOverlappingStackSlots(st, int(in.Offset), sz, 1)
		return
	}
	cnt := st.regs[reg].offCnt
	if cnt <= 0 {
		clearOverlappingStackSlots(st, 0, sz, 0)
		return
	}
	for i := 0; i < int(cnt); i++ {
		var fpOff int16
		if argAdd(st.regs[reg].off[i], int64(in.Offset), &fpOff) {
			clearOverlappingStackSlots(st, 0, sz, 0)
			break
		}
		clearOverlappingStackSlots(st, int(fpOff), sz, int(cnt))
	}
}

// canBeLocalFP is can_be_local_fp for depth 0.
func canBeLocalFP(regno int, at *argTrack) bool {
	return regno == ebpf.RegFP || at.frame == 0 || at.frame == argImprecise
}

// argTrackDeref is arg_track_deref: 8-byte reads through reg.
func argTrackDeref(in *linux.EBPFInstruction, st *argState, reg int) argTrack {
	if canBeLocalFP(reg, &st.regs[reg]) {
		return fillFromStack(in, st, reg)
	}
	return argNoneVal
}

// atomicLoadReg is bpf_atomic_load_reg: the register that gets the old value.
func atomicLoadReg(in *linux.EBPFInstruction) int {
	if in.Code&7 != ebpf.ClassSTX || in.Code&0xe0 != ebpf.ModeATOMIC {
		return -1
	}
	switch in.Immediate {
	case atomicLoadAcq:
		return int(in.Registers & 0xf)
	case atomicCmpxchgOp:
		return 0
	}
	if in.Immediate&atomicFetch != 0 {
		return int(in.Registers >> 4)
	}
	return -1
}

// argTrackXfer is arg_track_xfer for one frame: st becomes what follows the
// insn.
func (e *env) argTrackXfer(in *linux.EBPFInstruction, st *argState) {
	class := in.Code & 7
	code := in.Code & 0xf0
	dstNo, srcNo := int(in.Registers&0xf), int(in.Registers>>4)
	dst, src := &st.regs[dstNo], &st.regs[srcNo]
	mode := in.Code & 0xe0
	switch {
	case class == ebpf.ClassALU64 && in.Code&ebpf.SrcX == 0:
		if code == ebpf.OpMOV {
			*dst = argNoneVal
		} else if dst.frame >= 0 {
			switch code {
			case ebpf.OpADD:
				argPadd(dst, int64(in.Immediate))
			case ebpf.OpSUB:
				argPadd(dst, -int64(in.Immediate))
			default:
				// any other 64-bit alu on the pointer makes it imprecise
				dst.offCnt = 0
			}
		}
	case class == ebpf.ClassALU64:
		if code == ebpf.OpMOV {
			if in.Offset == 0 {
				*dst = *src
			} else {
				// the casts and sign extension destroy a pointer
				*dst = argNoneVal
			}
		} else {
			argTrackAlu64(dst, src)
		}
	case class == ebpf.ClassALU:
		// 32-bit alu destroys the pointer
		*dst = argNoneVal
	case class == ebpf.ClassJMP && code == ebpf.OpCALL:
		for r := 0; r <= 5; r++ {
			st.regs[r] = argNoneVal
		}
	case class == ebpf.ClassLDX:
		// only an 8-byte BPF_MEM load can be a fill
		if mode == ebpf.ModeMEM && in.Code&0x18 == ebpf.SizeDW {
			*dst = argTrackDeref(in, st, srcNo)
		} else {
			*dst = argNoneVal
		}
	case class == ebpf.ClassLD && mode == ebpf.ModeIMM:
		*dst = argNoneVal
	case class == ebpf.ClassSTX:
		sz := sizeBytes(in.Code)
		local := canBeLocalFP(dstNo, dst)
		switch {
		case mode == ebpf.ModeMEM || (mode == ebpf.ModeATOMIC && in.Immediate == atomicStoreRel):
			if local {
				spillToStack(in, st, dstNo, src, sz)
			}
		case mode == ebpf.ModeATOMIC && in.Immediate == atomicLoadAcq:
			if sz == 8 {
				*dst = argTrackDeref(in, st, srcNo)
			} else {
				*dst = argNoneVal
			}
		case mode == ebpf.ModeATOMIC:
			old := argNoneVal
			r := atomicLoadReg(in)
			if r >= 0 && sz == 8 {
				old = argTrackDeref(in, st, dstNo)
			}
			if local {
				clearStackForAllOffs(in, st, dstNo, sz)
			}
			if r >= 0 {
				st.regs[r] = old
			}
		}
	case class == ebpf.ClassST && mode == ebpf.ModeMEM:
		// BPF_ST to an FP-derived dst clears the overlapping stack slots
		if canBeLocalFP(dstNo, dst) {
			clearStackForAllOffs(in, st, dstNo, sizeBytes(in.Code))
		}
	}
}

// argAccess is struct arg_access_info.
type argAccess struct {
	size                         uint32
	mayRead, mayWrite, mustWrite bool
	bytesOnly                    bool
}

func (e *env) markRead(m *frameMasks, idx, lo, hi int, fill bool) {
	m.mayRead[idx].setRange(lo, hi)
	if fill {
		m.mayFill[idx].setRange(lo, hi)
	}
}

func (e *env) markReadAll(m *frameMasks, idx int, fill bool) {
	e.markRead(m, idx, 0, frameHalves-1, fill)
}

// recordStackAccessOff is record_stack_access_off.
func (e *env) recordStackAccessOff(m *frameMasks, arg *argTrack, offIdx int, info argAccess, idx int) {
	fpOff := int(arg.off[offIdx])
	if fpOff >= 0 {
		// out of bounds: the main pass rejects it
		return
	}
	// read and may_write marks include partially covered slots
	slotHi := (-fpOff - 1) / halfSize
	slotLo := 0
	if info.size != noSize {
		slotLo = max((-fpOff-int(info.size))/halfSize, 0)
	}
	if info.mayRead {
		e.markRead(m, idx, slotLo, slotHi, !info.bytesOnly)
	}
	if info.mayWrite {
		// a join of the offsets is a range: a write forgets the slots between them
		m.mayWrite[idx].setRange(slotLo, (-int(arg.off[0])-1)/halfSize)
	}
	if info.mustWrite && info.size != noSize && arg.offCnt == 1 {
		// only fully covered slots are def
		slotHi = -fpOff/halfSize - 1
		slotLo = max((-fpOff-int(info.size)+halfSize-1)/halfSize, 0)
		m.mustWrite[idx].setRange(slotLo, slotHi)
	}
}

// recordStackAccess is record_stack_access.
func (e *env) recordStackAccess(m *frameMasks, arg *argTrack, info argAccess, idx int) {
	if info.size == 0 {
		return
	}
	if arg.offCnt <= 0 {
		if info.mayRead {
			e.markReadAll(m, idx, !info.bytesOnly && arg.offCnt == 0)
		}
		if info.mayWrite {
			m.mayWrite[idx].setRange(0, frameHalves-1)
		}
		if arg.offCnt == 0 {
			return
		}
		// the main pass can widen the range below the bound: it finds bytes there
		info.size = noSize
	}
	for i := 0; i < absInt8(arg.offCnt); i++ {
		e.recordStackAccessOff(m, arg, i, info, idx)
	}
}

// recordImprecise is record_imprecise for the one frame.
func (e *env) recordImprecise(m *frameMasks, info argAccess, idx int) {
	if info.mayRead {
		e.markReadAll(m, idx, !info.bytesOnly)
	}
	if info.mayWrite {
		m.mayWrite[idx].setRange(0, frameHalves-1)
	}
}

// recordAccess records an access through ptr: record_stack_access for a
// frame pointer with offsets, record_imprecise for one without.
func (e *env) recordAccess(m *frameMasks, ptr *argTrack, info argAccess, idx int) {
	switch {
	case ptr.frame == 0:
		e.recordStackAccess(m, ptr, info, idx)
	case ptr.frame == argImprecise:
		e.recordImprecise(m, info, idx)
	}
}

// recordLoadStoreAccess is record_load_store_access.
func (e *env) recordLoadStoreAccess(m *frameMasks, at *[trackRegs]argTrack, idx int) {
	in := &e.raw[idx]
	class := in.Code & 7
	var ptr *argTrack
	var read, write bool
	switch class {
	case ebpf.ClassLDX:
		ptr, read = &at[in.Registers>>4], true
	case ebpf.ClassSTX:
		ptr = &at[in.Registers&0xf]
		if in.Code&0xe0 == ebpf.ModeATOMIC {
			switch in.Immediate {
			case atomicLoadAcq:
				ptr, read = &at[in.Registers>>4], true
			case atomicStoreRel:
				write = true
			default:
				read, write = true, true
			}
		} else {
			write = true
		}
	case ebpf.ClassST:
		ptr, write = &at[in.Registers&0xf], true
	default:
		return
	}
	// fold insn->off into the track
	var resolved argTrack
	if ptr.offCnt != 0 {
		resolved = argTrack{frame: ptr.frame, offCnt: ptr.offCnt}
		for oi := 0; oi < absInt8(ptr.offCnt); oi++ {
			if argAdd(ptr.off[oi], int64(in.Offset), &resolved.off[oi]) {
				resolved.offCnt = 0
				break
			}
		}
		ptr = &resolved
	}
	info := argAccess{mayRead: read, mayWrite: write, mustWrite: write, size: uint32(sizeBytes(in.Code))}
	info.bytesOnly = class == ebpf.ClassLDX && info.size < regSize && ptr.offCnt <= 0
	e.recordAccess(m, ptr, info, idx)
}

// helperStackAccess is bpf_helper_stack_access_bytes: what the helper does
// with the memory that argument arg (0 based) points to.
func (e *env) helperStackAccess(proto *helpers.Proto, arg int) argAccess {
	info := argAccess{size: noSize, mayRead: true, mayWrite: true}
	if proto == nil {
		return info
	}
	var read, write bool
	var size uint64 = noSize
	exact := true
	switch proto.Args[arg] {
	case helpers.ArgPtrToMapKey, helpers.ArgPtrToMapValue:
		// the map is not known here: the largest key or value, which is only a bound
		// so it is no definite write, and the read is kept (scan_all_maps)
		exact = false
		read = true
		var mx uint32
		for _, m := range e.maps {
			sp := m.Spec()
			if proto.Args[arg] == helpers.ArgPtrToMapKey {
				mx = max(mx, sp.KeySize)
			} else {
				mx = max(mx, sp.ValueSize)
			}
		}
		if mx == 0 {
			return info
		}
		size = uint64(mx)
	case helpers.ArgPtrToMemRdonly, helpers.ArgPtrToMemRdonlyOrNull, helpers.ArgPtrToUninitMem:
		write = proto.Args[arg] == helpers.ArgPtrToUninitMem
		read = !write
		if arg+1 < len(proto.Args) && (proto.Args[arg+1] == helpers.ArgConstSize ||
			proto.Args[arg+1] == helpers.ArgConstSizeOrZero) {
			if r := 1 + arg + 1; e.constRegMask[e.curInsn]&(1<<r) != 0 {
				size = uint64(e.constRegVals[e.curInsn][r])
			}
		}
	case helpers.ArgAnything:
		// a number that the program is free to choose: check_func_arg() does not look at it
		info.mayWrite = false
		return info
	default:
		return info
	}
	info.size = uint32(min(size, noSize))
	info.mayRead, info.mayWrite = read, write
	info.mustWrite = write && exact && info.size != noSize
	return info
}

// recordCallAccess is record_call_access for a helper: bpf_get_call_summary
// gives the number of arguments.
func (e *env) recordCallAccess(m *frameMasks, at *[trackRegs]argTrack, idx int) {
	in := &e.raw[idx]
	if in.Registers>>4 != 0 {
		return
	}
	proto := helpers.Lookup(in.Immediate, e.req.Type, e.req.ExpectedAttach)
	n := numArgRegs
	if proto != nil {
		n = 0
		for n < numArgRegs && proto.Args[n] != helpers.ArgUnused {
			n++
		}
	}
	e.curInsn = idx
	for r := 1; r <= n; r++ {
		a := &at[r]
		if !a.isFP() {
			continue
		}
		info := e.helperStackAccess(proto, r-1)
		if info.size == 0 {
			continue
		}
		info.bytesOnly = true
		e.recordAccess(m, a, info, idx)
	}
}

// argJoinAll is arg_track_join_all: what leaves an insn gets to a target.
func (e *env) argJoinAll(in *argState, out *argState) bool {
	if !in.regs[ebpf.RegFP].visited() {
		*in = *out
		return true
	}
	changed := false
	for r := range in.regs {
		if out.regs[r].frame == argNone && in.regs[r].frame == argNone {
			continue
		}
		n := argJoin(in.regs[r], out.regs[r])
		if !argEq(&n, &in.regs[r]) {
			in.regs[r], changed = n, true
		}
	}
	same := in.slots == out.slots
	// a change pays for the next visit of the target too
	c := uint64(costXreg)
	if same && !changed {
		c = costCopy
	}
	e.addCost(trackRegs+maxStackSlots, c)
	for r := 0; r < maxStackSlots && !same; r++ {
		if out.slots[r].frame == argNone && in.slots[r].frame == argNone {
			continue
		}
		n := argJoin(in.slots[r], out.slots[r])
		if !argEq(&n, &in.slots[r]) {
			in.slots[r], changed = n, true
		}
	}
	return changed
}

// computeStackMasks is bpf_compute_subprog_arg_access (compute_subprog_args
// and the records), update_instance and compute_may_write_masks for the one
// function. e.mayRead, e.mayWrite and e.liveStack are the masks of the 8-byte
// slots.
func (e *env) computeStackMasks() error {
	n := len(e.raw)
	m := &frameMasks{
		mayRead: make([]half, n), mustWrite: make([]half, n), liveBefore: make([]half, n),
		mayWrite: make([]half, n), mayFill: make([]half, n), fillBefore: make([]half, n),
	}
	e.stackMasks = m
	e.stackPtrs = make([]uint16, n)
	bytes := uint64(n) * uint64(maxStackSlots) * 12
	e.mem += bytes
	err := e.checkLimits()
	defer func() { e.mem -= bytes }()
	if err != nil {
		return err
	}
	unvisited := argTrack{frame: argUnvisited}
	atIn := make([]argState, n)
	for i := range atIn {
		for r := range atIn[i].regs {
			atIn[i].regs[r] = unvisited
		}
		for r := range atIn[i].slots {
			atIn[i].slots[r] = unvisited
		}
	}
	for r := range atIn[0].regs {
		atIn[0].regs[r] = argNoneVal
	}
	atIn[0].regs[ebpf.RegFP] = argSingle(0)
	for r := range atIn[0].slots {
		atIn[0].slots[r] = argNoneVal
	}
	// forward fixed-point iteration in reverse post order, over insns whose input changed
	changed := make([]bool, n)
	changed[0] = true
	e.addCost(uint64(n)*(trackRegs+maxStackSlots), costXreg)
	for again := true; again; {
		again = false
		for p := len(e.postorder) - 1; p >= 0; p-- {
			idx := e.postorder[p]
			if err := e.addCostAndCheck(1, costScan); err != nil {
				return err
			}
			if !changed[idx] {
				continue
			}
			changed[idx] = false
			out := atIn[idx]
			e.argTrackXfer(&e.raw[idx], &out)
			for _, t := range e.insnSuccessors(idx) {
				if t >= n {
					continue
				}
				if e.argJoinAll(&atIn[t], &out) {
					changed[t] = true
					again = true
				}
			}
		}
	}
	// record the accesses using the converged at_in (the reverse post order skips dead code)
	for p := len(e.postorder) - 1; p >= 0; p-- {
		idx := e.postorder[p]
		in := &e.raw[idx]
		at := &atIn[idx].regs
		e.recordLoadStoreAccess(m, (*[trackRegs]argTrack)(at[:]), idx)
		if in.Code == ebpf.ClassJMP|ebpf.OpCALL {
			e.recordCallAccess(m, (*[trackRegs]argTrack)(at[:]), idx)
		}
		var ptrs uint16
		for r := 0; r < ebpf.NumRegs; r++ {
			if at[r].isFP() {
				ptrs |= 1 << r
			}
		}
		e.stackPtrs[idx] |= ptrs
	}
	// update_instance: the fixed point of live_before
	words := uint64(1 + b2i(e.maxHalfMarked(m) >= 64))
	for again := true; again; {
		again = false
		if err := e.addCostAndCheck(uint64(len(e.postorder))*(4+words), costXreg); err != nil {
			return err
		}
		for _, idx := range e.postorder {
			again = e.updateInsn(m.mayRead, m.liveBefore, m.mustWrite, idx) || again
			again = e.updateInsn(m.mayFill, m.fillBefore, m.mustWrite, idx) || again
		}
	}
	// compute_may_write_masks
	e.mayRead = make([]uint64, n)
	e.mayWrite = make([]uint64, n)
	e.liveStack = make([]uint64, n)
	for _, idx := range e.postorder {
		e.mayRead[idx] = m.mayRead[idx].slots()
		e.mayWrite[idx] = m.mayWrite[idx].slots()
		e.liveStack[idx] = m.liveBefore[idx].slots()
	}
	return nil
}

func (e *env) maxHalfMarked(m *frameMasks) int {
	hi := -1
	for _, k := range [][]half{m.mayRead, m.mustWrite, m.mayWrite, m.mayFill} {
		for i := range k {
			for w := halfWords - 1; w >= 0; w-- {
				if k[i][w] != 0 {
					hi = max(hi, 64*w+63)
					break
				}
			}
		}
	}
	return hi
}

// updateInsn is update_insn: new_before = (new_after & ~must_write) | may_read.
func (e *env) updateInsn(read, before, mustWrite []half, idx int) bool {
	var after half
	for _, s := range e.insnSuccessors(idx) {
		if s < len(before) {
			after.or(&before[s])
		}
	}
	changed := false
	for w := range after {
		nb := after[w]&^mustWrite[idx][w] | read[idx][w]
		if nb != before[idx][w] {
			before[idx][w] = nb
			changed = true
		}
	}
	return changed
}

// stackSlotAlive is bpf_stack_slot_alive: is the half-slot read from the insn
// of the state on?
func (e *env) stackSlotAlive(st *verifierState, halfSpi int) bool {
	return e.stackMasks.liveBefore[st.insnIdx].has(halfSpi)
}

// stackSlotFilled is bpf_stack_slot_filled: can what is spilled to the half
// slot get back into a register?
func (e *env) stackSlotFilled(st *verifierState, halfSpi int) bool {
	return e.stackMasks.fillBefore[st.insnIdx].has(halfSpi)
}
