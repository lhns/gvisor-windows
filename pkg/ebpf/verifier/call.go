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

// Helper calls: kernel/bpf/verifier.c at Linux a79543c1 (check_helper_call,
// check_func_args, check_func_arg, check_reg_type, check_func_arg_reg_off,
// check_func_arg_nullability, check_func_arg_release, check_helper_mem_access,
// check_mem_size_reg, process_map_ptr_arg, process_const_alloc_mem_size,
// get_max_map_key, can_elide_value_nullness, mark_raw_stack,
// record_func_map, check_map_func_compatibility, do_refine_retval_range,
// clear_all_pkt_pointers, acquire_reference, release_reference,
// invalidate_reference).
//
// The source has argument types for kfuncs, BTF, dynptrs, locks and
// callbacks: helpers.ArgType has only the ones the 23 census helpers and
// the test-only helpers use, so only those paths are ported. What is left
// out because it cannot happen with them: sleepable and RCU contexts
// (check_map_func_compatibility's has_rcu_read_lock), callbacks, tail
// calls, sockmaps, map-in-map and BTF-typed returns. check_func_proto's
// static checks on a prototype (check_arg_pair_ok and the others) are
// tested over the table in call_test.go, not on every call.
//
// Stage 4 stub: size_at_max_offset asks bpf_equations_max_sum for a tighter
// bound of a variable-size access, which is S64_MAX without equations; the
// result is then the maximum of the size register.

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

const (
	maxErrno   = 4095    // MAX_ERRNO
	maxVarSiz  = 1 << 29 // BPF_MAX_VAR_SIZ
	numArgRegs = 5       // MAX_BPF_FUNC_REG_ARGS
)

// callMeta is struct bpf_call_arg_meta, as far as helpers use it.
type callMeta struct {
	fn *helpers.Proto

	// map is meta->map.ptr and map_uid.
	mapPtr maps.Map
	mapUID uint32

	// maxMapKey is meta->max_map_key: the largest key of a constant array
	// lookup, or MaxUint64.
	maxMapKey uint64

	// msizeMaxValue is meta->msize_max_value.
	msizeMaxValue uint64

	// raw is meta->arg_raw_mem per argument slot.
	raw [numArgRegs]rawMem

	// retMem is meta->ret_mem: the size of an allocation request.
	retMemFound bool
	retMemSize  uint32

	// releaseRegno is meta->release_regno (a register number, 0: none).
	releaseRegno uint8
}

// The predicates on argument types (kernel names in comments).
func argMaybeNull(a helpers.ArgType) bool { return a == helpers.ArgPtrToMemRdonlyOrNull }
func argIsRelease(a helpers.ArgType) bool { return a == helpers.ArgPtrToRingbufMemRelease }

// argIsRawMem is arg_type_is_raw_mem.
func argIsRawMem(a helpers.ArgType) bool { return a == helpers.ArgPtrToUninitMem }

// argIsMemSize is arg_type_is_mem_size.
func argIsMemSize(a helpers.ArgType) bool {
	return a == helpers.ArgConstSize || a == helpers.ArgConstSizeOrZero
}

// argIsScalar is arg_type_is_scalar.
func argIsScalar(a helpers.ArgType) bool {
	return argIsMemSize(a) || a == helpers.ArgConstAllocSizeOrZero
}

// argIsMem is base_type(a) == ARG_PTR_TO_MEM.
func argIsMem(a helpers.ArgType) bool {
	switch a {
	case helpers.ArgPtrToMemRdonly, helpers.ArgPtrToMemRdonlyOrNull, helpers.ArgPtrToUninitMem:
		return true
	}
	return false
}

// funcArgAccessType is func_arg_access_type: MEM_WRITE alone is an
// input/output buffer, with MEM_UNINIT an output. The census prototypes have
// no input/output buffer.
func funcArgAccessType(a helpers.ArgType) (read, write bool) {
	if a == helpers.ArgPtrToUninitMem {
		return false, true
	}
	return true, false
}

// memTypes is mem_types, without the BTF type.
var memTypes = [...]regType{
	ptrToStack, ptrToPacket, ptrToPacketMeta, ptrToMapKey, ptrToMapValue,
	ptrToMem, ptrToMem | memRingbuf, ptrToBuf, ptrToCtx,
}

// compatibleRegTypes is compatible_reg_types[base_type(arg_type)].
func compatibleRegTypes(a helpers.ArgType) []regType {
	switch a {
	case helpers.ArgPtrToMapKey, helpers.ArgPtrToMapValue:
		return memTypes[:]
	case helpers.ArgConstSize, helpers.ArgConstSizeOrZero, helpers.ArgConstAllocSizeOrZero:
		return []regType{scalarValue}
	case helpers.ArgConstMapPtr:
		return []regType{constPtrToMap}
	case helpers.ArgPtrToCtx:
		return []regType{ptrToCtx}
	case helpers.ArgPtrToRingbufMemRelease:
		return []regType{ptrToMem | memRingbuf}
	}
	if argIsMem(a) {
		return memTypes[:]
	}
	return nil
}

// checkRegType is check_reg_type.
func (e *env) checkRegType(reg *regState, argno uint8, a helpers.ArgType) error {
	compatible := compatibleRegTypes(a)
	if compatible == nil {
		e.log.printf("verifier bug: unsupported arg type %d\n", a)
		return linuxerr.EFAULT
	}
	typ := reg.typ
	// Fold the flags the argument type allows (see the source's comment).
	if a == helpers.ArgPtrToMemRdonly || a == helpers.ArgPtrToMemRdonlyOrNull {
		typ &^= memRdonly
	}
	if argMaybeNull(a) {
		typ &^= ptrMaybeNull
	}
	for _, t := range compatible {
		if typ == t {
			return nil
		}
	}
	e.log.printf("R%d type=%s expected=", argno, regTypeStr(reg.typ))
	for i, t := range compatible {
		if i > 0 {
			e.log.printf(", ")
		}
		e.log.printf("%s", regTypeStr(t))
	}
	e.log.printf("\n")
	return linuxerr.EACCES
}

// checkFuncArgRegOff is check_func_arg_reg_off.
func (e *env) checkFuncArgRegOff(reg *regState, argno uint8, a helpers.ArgType) error {
	// When a referenced register is passed to a release function, its
	// fixed offset must be 0.
	if argIsRelease(a) && (!reg.varOff.IsConst() || reg.varOff.Value != 0) {
		e.log.printf("R%d must have zero offset when passed to release func or trusted arg to kfunc\n", argno)
		return linuxerr.EINVAL
	}
	switch reg.typ {
	// Pointer types where both fixed and variable offset is explicitly allowed.
	case ptrToStack, ptrToPacket, ptrToPacketMeta, ptrToMapKey, ptrToMapValue,
		ptrToMem, ptrToMem | memRdonly, ptrToMem | memRingbuf,
		ptrToBuf, ptrToBuf | memRdonly, scalarValue:
		return nil
	}
	// All the rest must be rejected.
	return e.checkPtrOffReg(reg, argno, false)
}

// checkFuncArgNullability is check_func_arg_nullability: an argument that
// is not a scalar and may not be NULL must not be a NULL register or a
// pointer that may be NULL.
func (e *env) checkFuncArgNullability(reg *regState, argno uint8, a helpers.ArgType) error {
	if argIsScalar(a) || argMaybeNull(a) || (!registerIsNull(reg) && !typeMayBeNull(reg.typ)) {
		return nil
	}
	e.log.printf("Possibly NULL pointer passed to trusted R%d\n", argno)
	return linuxerr.EACCES
}

// checkFuncArgRelease is check_func_arg_release.
func (e *env) checkFuncArgRelease(reg *regState, argno uint8, a helpers.ArgType) error {
	if !argIsRelease(a) || e.regIsReferenced(reg) || registerIsNull(reg) {
		return nil
	}
	e.log.printf("release function %s expects referenced PTR_TO_BTF_ID passed to R%d\n", "helper", argno)
	return linuxerr.EINVAL
}

// regIsReferenced is reg_is_referenced.
func (e *env) regIsReferenced(reg *regState) bool {
	return findReferenceState(e.curState, reg.id)
}

// mayAccessDirectPktData is may_access_direct_pkt_data: a helper (meta set)
// decides by its prototype's pkt_access.
func (e *env) mayAccessDirectPktData(meta *callMeta, write bool) bool {
	switch e.req.Type {
	case linux.BPF_PROG_TYPE_CGROUP_SKB:
		if write {
			return false
		}
		fallthrough
	case linux.BPF_PROG_TYPE_SCHED_CLS, linux.BPF_PROG_TYPE_SCHED_ACT, linux.BPF_PROG_TYPE_XDP:
		if meta != nil {
			return meta.fn.PktAccess
		}
		if write {
			e.code.packetWrite = true
		}
		return true
	case linux.BPF_PROG_TYPE_CGROUP_SOCKOPT:
		if write {
			e.code.packetWrite = true
		}
		return true
	}
	return false
}

// checkHelperMemAccess is check_helper_mem_access: the helper accesses
// accessSize bytes at reg.
func (e *env) checkHelperMemAccess(reg *regState, argno uint8, accessSize int, write, zeroSizeAllowed bool,
	meta *callMeta) error {
	var raw *rawMem
	if meta != nil && argno >= 1 && argno <= numArgRegs {
		raw = &meta.raw[argno-1]
	}
	switch baseType(reg.typ) {
	case ptrToPacket, ptrToPacketMeta:
		if !e.mayAccessDirectPktData(meta, write) {
			e.log.printf("function access to the packet is not allowed\n")
			return linuxerr.EACCES
		}
		return e.checkPacketAccess(reg, argno, 0, accessSize, zeroSizeAllowed)
	case ptrToMapKey:
		if write {
			e.log.printf("R%d cannot write into %s\n", argno, regTypeStr(reg.typ))
			return linuxerr.EACCES
		}
		return e.checkMemRegionAccess(reg, argno, 0, accessSize, reg.mapPtr.Spec().KeySize, false)
	case ptrToMapValue:
		if err := e.checkMapAccessType(reg, 0, accessSize, write); err != nil {
			return err
		}
		return e.checkMapAccess(reg, argno, 0, accessSize, zeroSizeAllowed)
	case ptrToMem:
		if reg.typ&memRdonly != 0 && write {
			e.log.printf("R%d cannot write into %s\n", argno, regTypeStr(reg.typ))
			return linuxerr.EACCES
		}
		return e.checkMemRegionAccess(reg, argno, 0, accessSize, reg.memSize, zeroSizeAllowed)
	case ptrToStack:
		return e.checkStackRangeInitialized(reg, argno, 0, accessSize, zeroSizeAllowed, write, raw)
	}
	// scalar_value or invalid ptr (a context is not memory for a helper).
	// Allow zero-byte read from NULL, regardless of pointer type.
	if zeroSizeAllowed && accessSize == 0 && registerIsNull(reg) {
		return nil
	}
	e.log.printf("R%d type=%s expected=%s\n", argno, regTypeStr(reg.typ), regTypeStr(ptrToStack))
	return linuxerr.EACCES
}

// checkMemSizeReg is check_mem_size_reg: memReg points to memory of
// sizeReg bytes.
func (e *env) checkMemSizeReg(memReg, sizeReg *regState, memArgno, sizeArgno uint8, read, write,
	zeroSizeAllowed bool, meta *callMeta) error {
	// This is used to refine r0 return value bounds for helpers that
	// enforce this value as an upper bound on return values.
	meta.msizeMaxValue = sizeReg.r64.umax()

	// Check variable ranges byte by byte instead of using raw mode.
	if !sizeReg.varOff.IsConst() && memArgno >= 1 && memArgno <= numArgRegs {
		meta.raw[memArgno-1].varSize = true
	}
	if sizeReg.r64.smin() < 0 {
		e.log.printf("R%d min value is negative, either use unsigned or 'var &= const'\n", sizeArgno)
		return linuxerr.EACCES
	}
	if sizeReg.r64.umin() == 0 && !zeroSizeAllowed {
		e.log.printf("R%d invalid zero-sized read: u64=[%d,%d]\n", sizeArgno, sizeReg.r64.umin(), sizeReg.r64.umax())
		return linuxerr.EACCES
	}
	if sizeReg.r64.umax() >= maxVarSiz {
		e.log.printf("R%d unbounded memory access, use 'var &= const' or 'if (var < const)'\n", sizeArgno)
		return linuxerr.EACCES
	}
	size := int(e.sizeAtMaxOffset(memReg, sizeReg, memArgno, sizeArgno))
	var err error
	if read {
		err = e.checkHelperMemAccess(memReg, memArgno, size, false, zeroSizeAllowed, meta)
	}
	if err == nil && write {
		err = e.checkHelperMemAccess(memReg, memArgno, size, true, zeroSizeAllowed, meta)
	}
	if err != nil {
		e.log.printf("R%d and R%d memory, len pair leads to invalid memory access\n", memArgno, sizeArgno)
	}
	return err
}

// canElideValueNullness is can_elide_value_nullness: a lookup in these maps
// cannot fail for a key that is below max_entries.
func canElideValueNullness(m maps.Map) bool {
	if m.Flags()&linux.BPF_F_INNER_MAP != 0 {
		return false
	}
	switch m.Spec().Type {
	case linux.BPF_MAP_TYPE_ARRAY, linux.BPF_MAP_TYPE_PERCPU_ARRAY:
		return true
	}
	return false
}

// getMaxMapKey is get_max_map_key: the largest value of the key at the stack
// pointer key if it is a constant below maxEntries. ok is false for
// -EOPNOTSUPP.
func (e *env) getMaxMapKey(key *regState, keySize, maxEntries uint32) (value uint64, ok bool) {
	if key.typ != ptrToStack || !key.varOff.IsConst() {
		return 0, false
	}
	state := e.curState.curFunc()
	slot := -int(int64(key.varOff.Value)) - 1
	spi := slot / regSize
	off := slot % regSize
	ss := &state.stack[spi]
	stype := &ss.slotType

	// First handle precisely tracked STACK_ZERO.
	zeroSize := 0
	for i := off; i >= 0 && stype[i] == stackZero; i-- {
		zeroSize++
	}
	if zeroSize >= int(keySize) {
		return 0, true
	}
	// Check that stack contains a scalar spill of expected size.
	if !ss.isSpilledScalarReg() {
		return 0, false
	}
	spillSize := 0
	for i := off; i >= 0 && stype[i] == stackSpill; i-- {
		spillSize++
	}
	if spillSize != int(keySize) {
		return 0, false
	}
	// The slot has the range of the 64-bit register that was spilled. A
	// value below max_entries fits in the 4 bytes of the key.
	if umax := ss.spilled.r64.umax(); umax < uint64(maxEntries) {
		return umax, true
	}
	// The lookup can return NULL: nothing depends on the key.
	return 0, false
}

// checkFuncArg is check_func_arg for a helper. arg is the argument index,
// R(arg+1) its register.
func (e *env) checkFuncArg(meta *callMeta, arg int) error {
	fn := meta.fn
	regs := e.curState.regs()
	regno := uint8(arg + 1)
	reg := &regs[regno]
	a := fn.Args[arg]

	if err := e.checkRegArg(regno, srcOp); err != nil {
		return err
	}
	// is_pointer_value is false for a privileged load.
	if a == helpers.ArgAnything {
		return nil
	}
	if a == helpers.ArgPtrToMapValue && meta.mapPtr == nil {
		e.log.printf("verifier bug: invalid map_ptr to access map->type\n")
		return linuxerr.EFAULT
	}
	if argIsRawMem(a) {
		meta.raw[arg].uninit = true
	}
	if registerIsNull(reg) && argMaybeNull(a) {
		return nil
	}
	if err := e.checkFuncArgNullability(reg, regno, a); err != nil {
		return err
	}
	if err := e.checkRegType(reg, regno, a); err != nil {
		return err
	}
	if err := e.checkFuncArgReg(reg, regno, a); err != nil {
		return err
	}

	switch a {
	case helpers.ArgConstMapPtr:
		// bpf_map_xxx(map_ptr) call: remember that map_ptr (process_map_ptr_arg;
		// a second map argument does not exist).
		meta.mapPtr = reg.mapPtr
		meta.mapUID = reg.mapUID
	case helpers.ArgPtrToMapKey:
		// bpf_map_xxx(..., map_ptr, ..., key) call: check that
		// [key, key + map->key_size) are within stack limits and initialized.
		if meta.mapPtr == nil {
			e.log.printf("verifier bug: invalid map_ptr to access map->key\n")
			return linuxerr.EFAULT
		}
		spec := meta.mapPtr.Spec()
		if err := e.checkHelperMemAccess(reg, regno, int(spec.KeySize), false, false, meta); err != nil {
			return err
		}
		if canElideValueNullness(meta.mapPtr) {
			if v, ok := e.getMaxMapKey(reg, spec.KeySize, spec.MaxEntries); ok {
				meta.maxMapKey = v
			} else {
				meta.maxMapKey = ^uint64(0)
			}
		}
	case helpers.ArgPtrToMapValue:
		// bpf_map_xxx(..., map_ptr, ..., value) call: check
		// [value, value + map->value_size) validity.
		if meta.mapPtr == nil {
			e.log.printf("verifier bug: invalid map_ptr to access map->value\n")
			return linuxerr.EFAULT
		}
		return e.checkHelperMemAccess(reg, regno, int(meta.mapPtr.Spec().ValueSize), false, false, meta)
	case helpers.ArgConstAllocSizeOrZero:
		// process_const_alloc_mem_size.
		if meta.retMemFound {
			e.log.printf("verifier bug: only one allocation size argument permitted\n")
			return linuxerr.EFAULT
		}
		if !reg.varOff.IsConst() {
			e.log.printf("R%d is not a const\n", regno)
			return linuxerr.EINVAL
		}
		if reg.varOff.Value > 1<<32-1 {
			e.log.printf("R%d allocation size exceeds u32 max\n", regno)
			return linuxerr.EINVAL
		}
		meta.retMemSize = uint32(reg.varOff.Value)
		meta.retMemFound = true
	case helpers.ArgConstSize, helpers.ArgConstSizeOrZero:
		// The pair with the memory argument before it.
		prev := uint8(arg)
		buff := &regs[prev]
		read, write := funcArgAccessType(fn.Args[arg-1])
		zeroSizeAllowed := a == helpers.ArgConstSizeOrZero
		return e.checkMemSizeReg(buff, reg, prev, regno, read, write, zeroSizeAllowed, meta)
	}
	return nil
}

// checkFuncArgReg is the part of check_func_arg between check_reg_type and
// the per-type work: the register's offset and the release rules.
func (e *env) checkFuncArgReg(reg *regState, regno uint8, a helpers.ArgType) error {
	if err := e.checkFuncArgRegOff(reg, regno, a); err != nil {
		return err
	}
	return e.checkFuncArgRelease(reg, regno, a)
}

// markRawStack is mark_raw_stack: the stack bytes a helper writes with raw
// mode (no stack read) become STACK_MISC, after all arguments were checked.
func (e *env) markRawStack(meta *callMeta) error {
	regs := e.curState.regs()
	for slot := 0; slot < numArgRegs; slot++ {
		size := meta.raw[slot].size
		if size == 0 {
			continue
		}
		reg := &regs[slot+1]
		for i := 0; i < size; i++ {
			err := e.checkStackWriteFixedOff(e.curState.curFunc(), int(int64(reg.varOff.Value))+i, 1, -1)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// recordFuncMap is record_func_map without the fixups bookkeeping: a
// read-only map is not written by the program.
func (e *env) recordFuncMap(meta *callMeta, funcID int32) error {
	switch funcID {
	case helpers.FuncMapLookupElem, helpers.FuncMapUpdateElem, helpers.FuncMapDeleteElem:
	default:
		return nil
	}
	if meta.mapPtr == nil {
		e.log.printf("verifier bug: expected map for helper call\n")
		return linuxerr.EFAULT
	}
	if meta.mapPtr.Flags()&linux.BPF_F_RDONLY_PROG != 0 &&
		(funcID == helpers.FuncMapDeleteElem || funcID == helpers.FuncMapUpdateElem) {
		e.log.printf("write into map forbidden\n")
		return linuxerr.EACCES
	}
	return nil
}

// checkMapFuncCompatibility is check_map_func_compatibility for the six map
// types and the helpers that can exist (MAP_CREATE and helpers.Lookup bound
// both sides): a ring buffer takes only the ring buffer helpers and they
// take only a ring buffer; a DEVMAP_HASH takes only a lookup.
func (e *env) checkMapFuncCompatibility(m maps.Map, funcID int32) error {
	if m == nil {
		return nil
	}
	t := m.Spec().Type
	bad := false
	// First from the map's perspective ...
	switch t {
	case linux.BPF_MAP_TYPE_RINGBUF:
		bad = funcID != helpers.FuncRingbufOutput && funcID != helpers.FuncRingbufReserve
	case linux.BPF_MAP_TYPE_DEVMAP_HASH:
		bad = funcID != helpers.FuncMapLookupElem
	}
	// ... and second from the function itself.
	switch funcID {
	case helpers.FuncRingbufOutput, helpers.FuncRingbufReserve:
		bad = bad || t != linux.BPF_MAP_TYPE_RINGBUF
	}
	if bad {
		e.log.printf("cannot pass map_type %d into func %s#%d\n", t, helperName(funcID), funcID)
		return linuxerr.EINVAL
	}
	return nil
}

// helperName is func_id_name for the helpers that can be called.
func helperName(id int32) string {
	switch id {
	case helpers.FuncMapLookupElem:
		return "bpf_map_lookup_elem"
	case helpers.FuncMapUpdateElem:
		return "bpf_map_update_elem"
	case helpers.FuncMapDeleteElem:
		return "bpf_map_delete_elem"
	case helpers.FuncRingbufOutput:
		return "bpf_ringbuf_output"
	case helpers.FuncRingbufReserve:
		return "bpf_ringbuf_reserve"
	case helpers.FuncRingbufSubmit:
		return "bpf_ringbuf_submit"
	case helpers.FuncRingbufDiscard:
		return "bpf_ringbuf_discard"
	}
	return "unknown"
}

// markRegInvalid is mark_reg_invalid (allow_ptr_leaks).
func markRegInvalid(r *regState) { markRegUnknown(r) }

// clearAllPktPointers is clear_all_pkt_pointers: packet data might have
// moved, any old packet pointer is now invalid.
func (e *env) clearAllPktPointers() {
	forEachReg(e.curState, func(r *regState) {
		if regIsPktPointerAny(r) {
			markRegInvalid(r)
		}
	})
}

// acquireReference is acquire_reference: a new reference for the current
// state, and its id.
func (e *env) acquireReference(insnIdx int) uint32 {
	id := e.newID()
	e.curState.refs = append(e.curState.refs, refState{id: int(id), insnIdx: insnIdx})
	return id
}

// invalidateReference is invalidate_reference: the registers that have id,
// and those derived from it, are scalars from here on.
func (e *env) invalidateReference(id uint32) error {
	st := e.curState
	var stack []uint32
	push := func(id uint32) {
		if id == 0 {
			return
		}
		for _, s := range stack {
			if s == id {
				return
			}
		}
		stack = append(stack, id)
	}
	push(id)
	for len(stack) > 0 {
		id = stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		// Child references are inaccessible after the parent is released,
		// any child references that exist at this point are a leak.
		for _, r := range st.refs {
			if uint32(r.parentID) == id {
				e.log.printf("Leaking reference id=%d alloc_insn=%d. Release it first.\n", r.id, r.insnIdx)
				return linuxerr.EINVAL
			}
		}
		forEachReg(st, func(r *regState) {
			if r.id != id && r.parentID != id {
				return
			}
			// Free objects derived from the current object.
			if r.parentID == id {
				push(r.id)
			}
			markRegInvalid(r)
		})
	}
	return nil
}

// releaseReference is release_reference.
func (e *env) releaseReference(id uint32) error {
	if findReferenceState(e.curState, id) {
		releaseReferenceNomark(e.curState, id)
	}
	return e.invalidateReference(id)
}

// doRefineRetvalRange is do_refine_retval_range for the helpers that have a
// range: probe_read_str (the size it was given) and get_smp_processor_id.
func (e *env) doRefineRetvalRange(meta *callMeta, funcID int32) {
	if meta.fn.Ret != helpers.RetInteger {
		return
	}
	ret := &e.curState.regs()[0]
	switch funcID {
	case helpers.FuncProbeReadStr:
		ret.r64 = cnum64FromSRange(-maxErrno, int64(meta.msizeMaxValue))
		ret.r32 = cnum32FromSRange(-maxErrno, int32(meta.msizeMaxValue))
		scalarBoundsSync(&ret.scalar)
	case helpers.FuncGetSMPProcessorID:
		n := max(e.req.NCPU, 1)
		ret.r64 = cnum64FromURange(0, uint64(n-1))
		ret.r32 = cnum32FromURange(0, uint32(n-1))
		scalarBoundsSync(&ret.scalar)
	}
	e.regBoundsSanityCheck(ret, "retval")
}

// checkHelperCall is check_helper_call for BPF_CALL with src_reg 0.
func (e *env) checkHelperCall(in *linux.EBPFInstruction) error {
	funcID := in.Immediate
	// find function prototype.
	fn := helpers.Lookup(funcID, e.req.Type, e.req.ExpectedAttach)
	if fn == nil {
		e.log.printf("program of this type cannot use helper %s#%d\n", helperName(funcID), funcID)
		return linuxerr.EINVAL
	}
	// eBPF programs must be GPL compatible to use GPL-ed functions.
	if !e.req.GPL && fn.GPLOnly {
		e.log.printf("cannot call GPL-restricted function from non-GPL compatible program\n")
		return linuxerr.EINVAL
	}
	e.helperAux[e.insnIdx] = fn

	meta := &callMeta{fn: fn}
	for arg := 0; arg < numArgRegs && fn.Args[arg] != helpers.ArgUnused; arg++ {
		if argIsRelease(fn.Args[arg]) {
			meta.releaseRegno = uint8(arg + 1)
		}
	}
	for arg := 0; arg < numArgRegs && fn.Args[arg] != helpers.ArgUnused; arg++ {
		if err := e.checkFuncArg(meta, arg); err != nil {
			return err
		}
	}
	if err := e.recordFuncMap(meta, funcID); err != nil {
		return err
	}
	regs := e.curState.regs()
	if err := e.markRawStack(meta); err != nil {
		return err
	}
	if meta.releaseRegno != 0 {
		reg := &regs[meta.releaseRegno]
		if !registerIsNull(reg) {
			if !e.regIsReferenced(reg) {
				return linuxerr.EINVAL
			}
			if err := e.releaseReference(reg.id); err != nil {
				return err
			}
		}
	}

	// reset caller saved regs (caller_saved[] has R0 too: a void helper
	// leaves no id behind).
	for i := 0; i <= 5; i++ {
		markRegNotInit(&regs[i])
	}

	// update return register (already marked as written above).
	retFlag := regType(0)
	switch fn.Ret {
	case helpers.RetInteger:
		markRegUnknown(&regs[0])
	case helpers.RetVoid:
		regs[0].typ = notInit
	case helpers.RetPtrToMapValueOrNull:
		// There is no offset yet applied, variable or fixed.
		markRegKnownZero(&regs[0])
		retFlag = ptrMaybeNull
		// remember map_ptr, so that check_map_access() can check
		// 'value_size' boundary of memory access to map element returned
		// from bpf_map_lookup_elem().
		if meta.mapPtr == nil {
			e.log.printf("verifier bug: unexpected null map_ptr\n")
			return linuxerr.EFAULT
		}
		if funcID == helpers.FuncMapLookupElem && canElideValueNullness(meta.mapPtr) &&
			meta.maxMapKey < uint64(meta.mapPtr.Spec().MaxEntries) {
			retFlag = 0
		}
		regs[0].mapPtr = meta.mapPtr
		regs[0].mapUID = meta.mapUID
		regs[0].typ = ptrToMapValue | retFlag
		if retFlag&ptrMaybeNull != 0 {
			regs[0].id = e.newID()
		}
	case helpers.RetPtrToRingbufMemOrNull:
		markRegKnownZero(&regs[0])
		regs[0].typ = ptrToMem | memRingbuf | ptrMaybeNull
		regs[0].memSize = meta.retMemSize
	default:
		e.log.printf("unknown return type %d of func %s#%d\n", fn.Ret, helperName(funcID), funcID)
		return linuxerr.EINVAL
	}
	if typeMayBeNull(regs[0].typ) && regs[0].id == 0 {
		regs[0].id = e.newID()
	}
	// is_acquire_function: ringbuf_reserve (sockmap lookups and the
	// socket lookups cannot be called).
	if funcID == helpers.FuncRingbufReserve {
		regs[0].id = e.acquireReference(e.insnIdx)
	}

	e.doRefineRetvalRange(meta, funcID)

	if err := e.checkMapFuncCompatibility(meta.mapPtr, funcID); err != nil {
		return err
	}
	// With LD_ABS/IND some JITs save/restore skb from r1.
	if fn.ChangesPktData {
		e.clearAllPktPointers()
	}
	return nil
}

// sizeAtMaxOffset is size_at_max_offset: the check looks at the bytes from the
// smallest offset to the largest offset plus the size. The largest offset and
// the largest size do not have to go together:
//
//	read(buf + off, 64 - off);
//
// So the result is not the size of the access. It is 0 for off = 0..64. The
// checked bytes of a packet pointer are relative to the pointer. It needs the
// largest size.
func (e *env) sizeAtMaxOffset(memReg, sizeReg *regState, memArgno, sizeArgno uint8) uint32 {
	t := baseType(memReg.typ)
	if (t != ptrToMapValue && t != ptrToMem && t != ptrToStack) ||
		memReg.r64.smin() <= -maxVarOff || memReg.r64.smax() >= maxVarOff {
		return uint32(sizeReg.r64.umax())
	}
	end := e.equationsMaxSum(int(memArgno), int(sizeArgno))
	smax := memReg.r64.smax()
	end = min(max(end, smax+int64(sizeReg.r64.umin())), smax+int64(sizeReg.r64.umax()))
	return uint32(end - smax)
}
