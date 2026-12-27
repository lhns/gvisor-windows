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

// Memory access rules: kernel/bpf/verifier.c at Linux a79543c1
// (check_mem_access and its per-type parts: __check_mem_access,
// check_mem_region_access, __check_ptr_off_reg, check_map_access_type,
// check_map_access, check_packet_access, may_access_direct_pkt_data,
// check_ctx_access, mark_ctx_reg, check_sock_access, check_ptr_alignment;
// check_load_mem, check_store_reg, check_atomic_rmw, save_aux_ptr_type,
// check_ld_abs).
//
// A privileged load: is_pointer_value is always false (allow_ptr_leaks), so
// the "leaks addr" checks are not here. Not here either, because no such
// register can exist: BTF pointers, arena, flow keys, tp buffers and
// kptr/spin lock fields of map values. A read of a read-only map yields an
// unknown scalar, not the frozen value (the map interface has no frozen
// state; check_map_mem_read's constant is a precision gain only).

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

func sizeBytes(code uint8) int {
	switch code & 0x18 {
	case ebpf.SizeW:
		return 4
	case ebpf.SizeH:
		return 2
	case ebpf.SizeB:
		return 1
	}
	return 8
}

// checkMemAccessBounds is __check_mem_access.
func (e *env) checkMemAccessBounds(reg *regState, off int32, size int, memSize uint32, zeroSizeAllowed bool) error {
	sizeOK := size > 0 || (size == 0 && zeroSizeAllowed)
	if off >= 0 && sizeOK && uint64(off)+uint64(size) <= uint64(memSize) {
		return nil
	}
	switch reg.typ {
	case ptrToMapKey:
		e.log.printf("invalid access to map key, key_size=%d off=%d size=%d\n", memSize, off, size)
	case ptrToMapValue:
		e.log.printf("invalid access to map value, value_size=%d off=%d size=%d\n", memSize, off, size)
	case ptrToPacket, ptrToPacketMeta, ptrToPacketEnd:
		e.log.printf("invalid access to packet, off=%d size=%d, (id=%d,off=%d,r=%d)\n", off, size, reg.id, off, memSize)
	case ptrToCtx:
		e.log.printf("invalid access to context, ctx_size=%d off=%d size=%d\n", memSize, off, size)
	default:
		e.log.printf("invalid access to memory, mem_size=%d off=%d size=%d\n", memSize, off, size)
	}
	return linuxerr.EACCES
}

// checkMemRegionAccess is check_mem_region_access: a read or write of a
// memory region with a possible variable offset.
func (e *env) checkMemRegionAccess(reg *regState, argno uint8, off, size int, memSize uint32, zeroSizeAllowed bool) error {
	smin := reg.r64.smin()
	// Both the minimum and the maximum of the offset must be inside. The
	// minimum matters with signed bounds, where the floor can be negative.
	if smin < 0 && (smin == -1<<63 || int64(off)+smin != int64(int32(int64(off)+smin)) || smin+int64(off) < 0) {
		e.log.printf("R%d min value is negative, either use unsigned index or do a if (index >=0) check.\n", argno)
		return linuxerr.EACCES
	}
	if err := e.checkMemAccessBounds(reg, int32(smin+int64(off)), size, memSize, zeroSizeAllowed); err != nil {
		e.log.printf("R%d min value is outside of the allowed memory range\n", argno)
		return err
	}
	// If we haven't set a max value then we need to bail since we can't be
	// sure we won't do bad things.
	if reg.r64.umax() >= maxVarOff {
		e.log.printf("R%d unbounded memory access, make sure to bounds check any such access\n", argno)
		return linuxerr.EACCES
	}
	if err := e.checkMemAccessBounds(reg, int32(reg.r64.umax()+uint64(int64(off))), size, memSize, zeroSizeAllowed); err != nil {
		e.log.printf("R%d max value is outside of the allowed memory range\n", argno)
		return err
	}
	return nil
}

// checkPtrOffReg is __check_ptr_off_reg.
func (e *env) checkPtrOffReg(reg *regState, argno uint8, fixedOffOK bool) error {
	if !reg.varOff.IsConst() {
		e.log.printf("variable %s access var_off=%s disallowed\n", regTypeStr(reg.typ), reg.varOff)
		return linuxerr.EACCES
	}
	if reg.r64.smin() < 0 {
		e.log.printf("negative offset %s ptr R%d off=%d disallowed\n", regTypeStr(reg.typ), argno, reg.varOff.Value)
		return linuxerr.EACCES
	}
	if !fixedOffOK && reg.varOff.Value != 0 {
		e.log.printf("dereference of modified %s ptr R%d off=%d disallowed\n", regTypeStr(reg.typ), argno, reg.varOff.Value)
		return linuxerr.EACCES
	}
	return nil
}

// checkMapAccessType is check_map_access_type (bpf_map_flags_to_cap).
func (e *env) checkMapAccessType(reg *regState, off, size int, write bool) error {
	m := reg.mapPtr
	flags := m.Flags()
	canRead := flags&linux.BPF_F_WRONLY_PROG == 0 || flags&linux.BPF_F_RDONLY_PROG != 0
	canWrite := flags&linux.BPF_F_RDONLY_PROG == 0
	if write && !canWrite {
		e.log.printf("write into map forbidden, value_size=%d off=%d size=%d\n",
			m.Spec().ValueSize, reg.r64.smin()+int64(off), size)
		return linuxerr.EACCES
	}
	if !write && !canRead {
		e.log.printf("read from map forbidden, value_size=%d off=%d size=%d\n",
			m.Spec().ValueSize, reg.r64.smin()+int64(off), size)
		return linuxerr.EACCES
	}
	return nil
}

// checkMapAccess is check_map_access (no BTF record, so no special fields).
func (e *env) checkMapAccess(reg *regState, argno uint8, off, size int, zeroSizeAllowed bool) error {
	return e.checkMemRegionAccess(reg, argno, off, size, reg.mapPtr.Spec().ValueSize, zeroSizeAllowed)
}

// mayAccessDirectPktData is may_access_direct_pkt_data without a helper
// (meta is nil): chunk 3 adds the helper's pkt_access.
func (e *env) mayAccessDirectPktData(write bool) bool {
	switch e.req.Type {
	case linux.BPF_PROG_TYPE_CGROUP_SKB:
		if write {
			return false
		}
		return true
	case linux.BPF_PROG_TYPE_SCHED_CLS, linux.BPF_PROG_TYPE_SCHED_ACT, linux.BPF_PROG_TYPE_XDP,
		linux.BPF_PROG_TYPE_CGROUP_SOCKOPT:
		if write {
			e.code.packetWrite = true
		}
		return true
	}
	return false
}

// checkPacketAccess is check_packet_access.
func (e *env) checkPacketAccess(reg *regState, argno uint8, off, size int, zeroSizeAllowed bool) error {
	if reg.rng < 0 {
		e.log.printf("R%d offset is outside of the packet\n", argno)
		return linuxerr.EINVAL
	}
	return e.checkMemRegionAccess(reg, argno, off, size, uint32(reg.rng), zeroSizeAllowed)
}

// checkCtxAccess is check_ctx_access: a fixed offset only (a program type
// that rewrites ctx accesses has no modified ctx pointer), then
// __check_ctx_access through the type's table.
func (e *env) checkCtxAccess(reg *regState, argno uint8, off, size int, write bool) (*ctx.Field, uint8, error) {
	// Only kprobe and tracepoint contexts are not rewritten.
	fixedOffOK := e.req.Type == linux.BPF_PROG_TYPE_KPROBE || e.req.Type == linux.BPF_PROG_TYPE_TRACEPOINT
	if err := e.checkPtrOffReg(reg, argno, fixedOffOK); err != nil {
		return nil, 0, err
	}
	off += int(reg.r64.umax())
	if t := ctx.Lookup(e.req.Type); t != nil {
		if f, shift, _, ok := t.ValidAccess(int32(off), uint32(size), write, e.req.ExpectedAttach); ok {
			return f, shift, nil
		}
	}
	e.log.printf("invalid bpf_context access off=%d size=%d\n", off, size)
	return nil, 0, linuxerr.EACCES
}

// markCtxReg is mark_ctx_reg: reg gets what a load of field f yields.
func (e *env) markCtxReg(reg *regState, f *ctx.Field) {
	if f == nil || f.Result == ctx.Scalar {
		markRegUnknown(reg)
		return
	}
	var t regType
	switch f.Result {
	case ctx.Packet:
		t = ptrToPacket
	case ctx.PacketEnd:
		t = ptrToPacketEnd
	case ctx.PacketMeta:
		t = ptrToPacketMeta
	case ctx.SockCommon:
		t = ptrToSockCommon
	case ctx.Socket:
		t = ptrToSocket
	default:
		markRegUnknown(reg)
		return
	}
	if f.MaybeNull {
		t |= ptrMaybeNull
	}
	markRegKnownZero(reg)
	if f.MaybeNull && reg.id == 0 {
		reg.id = e.newID()
	}
	reg.typ = t
}

// checkSockAccess is check_sock_access (loads only; the caller rejects
// writes).
func (e *env) checkSockAccess(reg *regState, argno uint8, off, size int) (*ctx.Field, uint8, error) {
	if reg.r64.smin() < 0 {
		e.log.printf("R%d min value is negative, either use unsigned index or do a if (index >=0) check.\n", argno)
		return nil, 0, linuxerr.EACCES
	}
	switch reg.typ {
	case ptrToSockCommon, ptrToSocket:
		if f, shift, _, ok := ctx.SockAccess(reg.typ == ptrToSockCommon, int32(off), uint32(size)); ok {
			return f, shift, nil
		}
	}
	// PTR_TO_TCP_SOCK and PTR_TO_XDP_SOCK have no valid access here.
	e.log.printf("R%d invalid %s access off=%d size=%d\n", argno, regTypeStr(reg.typ), off, size)
	return nil, 0, linuxerr.EACCES
}

// checkPtrAlignment is check_ptr_alignment.
func (e *env) checkPtrAlignment(reg *regState, off, size int, strictOnce bool) error {
	strict := e.strictAlignment || strictOnce
	desc := ""
	switch reg.typ {
	case ptrToPacket, ptrToPacketMeta:
		// Special case, because of NET_IP_ALIGN. Given metadata sits right
		// in front, treat it the very same way.
		if !strict || size == 1 {
			return nil
		}
		const ipAlign = 2
		if !ebpf.TnumIsAligned(ebpf.TnumAdd(reg.varOff, ebpf.TnumConst(uint64(int64(ipAlign+off)))), uint64(size)) {
			e.log.printf("misaligned packet access off %d+%s+%d+%d size %d\n", ipAlign, reg.varOff, off, 0, size)
			return linuxerr.EACCES
		}
		return nil
	case ptrToMapKey:
		desc = "key "
	case ptrToMapValue:
		desc = "value "
	case ptrToCtx:
		desc = "context "
	case ptrToStack:
		desc = "stack "
		// The spill tracking relies on stack accesses being aligned.
		strict = true
	case ptrToSocket:
		desc = "sock "
	case ptrToSockCommon:
		desc = "sock_common "
	case ptrToTCPSock:
		desc = "tcp_sock "
	case ptrToXDPSock:
		desc = "xdp_sock "
	}
	// check_generic_ptr_alignment: byte size accesses are always allowed.
	if !strict || size == 1 {
		return nil
	}
	if !ebpf.TnumIsAligned(ebpf.TnumAdd(reg.varOff, ebpf.TnumConst(uint64(int64(off)))), uint64(size)) {
		e.log.printf("misaligned %saccess off %s+%d size %d\n", desc, reg.varOff, off, size)
		return linuxerr.EACCES
	}
	return nil
}

// checkMemAccess is check_mem_access: whether memory at reg + off is
// accessible. For a write valueRegno is the register stored (-1: an unknown
// value or an immediate); for a read it receives the value (-1: don't care).
func (e *env) checkMemAccess(reg *regState, argno uint8, off int, sizeCode uint8, write bool,
	valueRegno int, strictOnce bool) error {
	regs := e.curState.regs()
	size := sizeBytes(sizeCode)
	if err := e.checkPtrAlignment(reg, off, size, strictOnce); err != nil {
		return err
	}
	var err error
	switch {
	case reg.typ == ptrToMapKey:
		if write {
			e.log.printf("write to change key R%d not allowed\n", argno)
			return linuxerr.EACCES
		}
		if err = e.checkMemRegionAccess(reg, argno, off, size, reg.mapPtr.Spec().KeySize, false); err != nil {
			return err
		}
		if valueRegno >= 0 {
			markRegUnknown(&regs[valueRegno])
		}
	case reg.typ == ptrToMapValue:
		if err = e.checkMapAccessType(reg, off, size, write); err != nil {
			return err
		}
		if err = e.checkMapAccess(reg, argno, off, size, false); err != nil {
			return err
		}
		if !write && valueRegno >= 0 {
			markRegUnknown(&regs[valueRegno])
		}
	case baseType(reg.typ) == ptrToMem:
		rdonly := reg.typ&memRdonly != 0
		if typeMayBeNull(reg.typ) {
			e.log.printf("R%d invalid mem access '%s'\n", argno, regTypeStr(reg.typ))
			return linuxerr.EACCES
		}
		if write && rdonly {
			e.log.printf("R%d cannot write into %s\n", argno, regTypeStr(reg.typ))
			return linuxerr.EACCES
		}
		if err = e.checkMemRegionAccess(reg, argno, off, size, reg.memSize, false); err == nil &&
			valueRegno >= 0 && (!write || rdonly) {
			markRegUnknown(&regs[valueRegno])
		}
	case reg.typ == ptrToCtx:
		var f *ctx.Field
		var shift uint8
		f, shift, err = e.checkCtxAccess(reg, argno, off, size, write)
		if err == nil {
			e.recordCtx(f, shift)
			if !write && valueRegno >= 0 {
				e.markCtxReg(&regs[valueRegno], f)
			}
		}
	case reg.typ == ptrToStack:
		if err = e.checkStackAccessWithinBounds(reg, argno, off, size, write); err != nil {
			return err
		}
		if !write {
			err = e.checkStackRead(reg, argno, off, size, valueRegno)
		} else {
			err = e.checkStackWrite(reg, off, size, valueRegno)
		}
	case typeIsPktPointer(reg.typ):
		if write && !e.mayAccessDirectPktData(true) {
			e.log.printf("cannot write into packet\n")
			return linuxerr.EACCES
		}
		if err = e.checkPacketAccess(reg, argno, off, size, false); err == nil && !write && valueRegno >= 0 {
			markRegUnknown(&regs[valueRegno])
		}
	case reg.typ == ptrToSocket || reg.typ == ptrToSockCommon || reg.typ == ptrToTCPSock ||
		reg.typ == ptrToXDPSock:
		if write {
			e.log.printf("R%d cannot write into %s\n", argno, regTypeStr(reg.typ))
			return linuxerr.EACCES
		}
		var f *ctx.Field
		var shift uint8
		f, shift, err = e.checkSockAccess(reg, argno, off, size)
		if err == nil {
			e.recordCtx(f, shift)
			if valueRegno >= 0 {
				markRegUnknown(&regs[valueRegno])
			}
		}
	default:
		e.log.printf("R%d invalid mem access '%s'\n", argno, regTypeStr(reg.typ))
		return linuxerr.EACCES
	}
	if err == nil && size < regSize && valueRegno >= 0 && !write && regs[valueRegno].typ == scalarValue {
		// b/h/w load zero-extends, mark upper bits as known 0.
		coerceScalarToSize(&regs[valueRegno].scalar, size)
	}
	return err
}

// recordCtx stores what the interpreter needs to access a context or socket
// field (Insn.Aux), and what the program uses of the packet.
func (e *env) recordCtx(f *ctx.Field, shift uint8) {
	if f == nil {
		return
	}
	a := &e.ctxAux[e.insnIdx]
	a.field, a.shift, a.kind = uint16(f.ID), shift, f.Result
	switch f.Result {
	case ctx.Packet, ctx.PacketEnd, ctx.PacketMeta:
		if e.req.Type == linux.BPF_PROG_TYPE_CGROUP_SOCKOPT {
			e.code.usesOptval = true
		} else {
			e.code.directPacketAccess = true
		}
	}
}

// reg type mismatch of save_aux_ptr_type: an insn that is used with a
// context or socket pointer on one path must not be used with another
// pointer on another path (the access is recorded per insn).
func regTypeMismatchOK(t regType) bool {
	switch baseType(t) {
	case ptrToCtx, ptrToSocket, ptrToSockCommon, ptrToTCPSock, ptrToXDPSock, ptrToBTFID, ptrToArena:
		return false
	}
	return true
}

// saveAuxPtrType is save_aux_ptr_type (the trust merge of PTR_TO_MEM and
// BTF pointers does not apply).
func (e *env) saveAuxPtrType(t regType) error {
	prev := &e.ptrType[e.insnIdx]
	switch {
	case *prev == notInit:
		*prev = t
	case t != *prev && (!regTypeMismatchOK(t) || !regTypeMismatchOK(*prev)):
		e.log.printf("same insn cannot be used with different pointers\n")
		return linuxerr.EINVAL
	}
	return nil
}

// checkLoadMem is check_load_mem.
func (e *env) checkLoadMem(in *linux.EBPFInstruction, strictOnce bool) error {
	regs := e.curState.regs()
	srcNo, dstNo := in.Registers>>4, in.Registers&0xf
	if err := e.checkRegArg(srcNo, srcOp); err != nil {
		return err
	}
	if err := e.checkRegArg(dstNo, dstOpNoMark); err != nil {
		return err
	}
	srcType := regs[srcNo].typ
	if err := e.checkMemAccess(&regs[srcNo], srcNo, int(in.Offset), in.Code, false, int(dstNo), strictOnce); err != nil {
		return err
	}
	if err := e.saveAuxPtrType(srcType); err != nil {
		return err
	}
	e.regBoundsSanityCheck(&regs[dstNo], "ldx")
	return nil
}

// checkStoreReg is check_store_reg.
func (e *env) checkStoreReg(in *linux.EBPFInstruction, strictOnce bool) error {
	regs := e.curState.regs()
	srcNo, dstNo := in.Registers>>4, in.Registers&0xf
	if err := e.checkRegArg(srcNo, srcOp); err != nil {
		return err
	}
	if err := e.checkRegArg(dstNo, srcOp); err != nil {
		return err
	}
	dstType := regs[dstNo].typ
	if err := e.checkMemAccess(&regs[dstNo], dstNo, int(in.Offset), in.Code, true, int(srcNo), strictOnce); err != nil {
		return err
	}
	return e.saveAuxPtrType(dstType)
}

// checkStoreImm is the BPF_ST case of do_check_insn.
func (e *env) checkStoreImm(in *linux.EBPFInstruction) error {
	regs := e.curState.regs()
	dstNo := in.Registers & 0xf
	if err := e.checkRegArg(dstNo, srcOp); err != nil {
		return err
	}
	dstType := regs[dstNo].typ
	if err := e.checkMemAccess(&regs[dstNo], dstNo, int(in.Offset), in.Code, true, -1, false); err != nil {
		return err
	}
	return e.saveAuxPtrType(dstType)
}

// atomicPtrTypeOK is atomic_ptr_type_ok.
func atomicPtrTypeOK(t regType) bool {
	return t != ptrToCtx && !typeIsPktPointer(t) && t != ptrToFlowKeys &&
		t != ptrToSocket && t != ptrToSockCommon && t != ptrToTCPSock && t != ptrToXDPSock
}

// checkAtomic is check_atomic and check_atomic_rmw for BPF_ADD (the other
// operations are rejected before: accepted deviation, EINVAL).
func (e *env) checkAtomic(in *linux.EBPFInstruction) error {
	if in.Immediate != 0 { // BPF_ADD
		e.log.printf("BPF_ATOMIC uses invalid atomic opcode %02x\n", in.Immediate)
		return linuxerr.EINVAL
	}
	if sz := in.Code & 0x18; sz != ebpf.SizeW && sz != ebpf.SizeDW {
		e.log.printf("invalid atomic operand size\n")
		return linuxerr.EINVAL
	}
	regs := e.curState.regs()
	srcNo, dstNo := in.Registers>>4, in.Registers&0xf
	if err := e.checkRegArg(srcNo, srcOp); err != nil {
		return err
	}
	if err := e.checkRegArg(dstNo, srcOp); err != nil {
		return err
	}
	dst := &regs[dstNo]
	if !atomicPtrTypeOK(dst.typ) {
		e.log.printf("BPF_ATOMIC stores into R%d %s is not allowed\n", dstNo, regTypeStr(dst.typ))
		return linuxerr.EACCES
	}
	// Check whether we can read the memory.
	if err := e.checkMemAccess(dst, dstNo, int(in.Offset), in.Code, false, -1, true); err != nil {
		return err
	}
	if err := e.saveAuxPtrType(dst.typ); err != nil {
		return err
	}
	// Check whether we can write into the same memory.
	return e.checkMemAccess(dst, dstNo, int(in.Offset), in.Code, true, -1, true)
}

// mayAccessSkb is may_access_skb.
func mayAccessSkb(t linux.BPFProgramType) bool {
	switch t {
	case linux.BPF_PROG_TYPE_SOCKET_FILTER, linux.BPF_PROG_TYPE_SCHED_CLS, linux.BPF_PROG_TYPE_SCHED_ACT:
		return true
	}
	return false
}

// checkResourceLeak is check_resource_leak without locks: an acquired
// reference is still held.
func (e *env) checkResourceLeak(prefix string) error {
	if len(e.curState.refs) == 0 {
		return nil
	}
	for _, r := range e.curState.refs {
		e.log.printf("Unreleased reference id=%d alloc_insn=%d\n", r.id, r.insnIdx)
	}
	e.log.printf("%s would lead to reference leak\n", prefix)
	return linuxerr.EINVAL
}

// checkLdAbs is check_ld_abs: LD_ABS and LD_IND are calls of the packet
// loader with R6 as the skb: they scratch R1 to R5 and give R0.
func (e *env) checkLdAbs(in *linux.EBPFInstruction) error {
	const ctxReg = 6
	regs := e.curState.regs()
	if !mayAccessSkb(e.req.Type) {
		e.log.printf("BPF_LD_[ABS|IND] instructions not allowed for this program type\n")
		return linuxerr.EINVAL
	}
	if err := e.checkRegArg(ctxReg, srcOp); err != nil {
		return err
	}
	if err := e.checkResourceLeak("BPF_LD_[ABS|IND]"); err != nil {
		return err
	}
	if regs[ctxReg].typ != ptrToCtx {
		e.log.printf("at the time of BPF_LD_ABS|IND R6 != pointer to skb\n")
		return linuxerr.EINVAL
	}
	if in.Code&0xe0 == ebpf.ModeIND {
		if err := e.checkRegArg(in.Registers>>4, srcOp); err != nil {
			return err
		}
	}
	if err := e.checkPtrOffReg(&regs[ctxReg], ctxReg, false); err != nil {
		return err
	}
	// Reset caller saved regs to unreadable.
	for i := 1; i <= 5; i++ {
		markRegNotInit(&regs[i])
	}
	// R0 is readable, it has the value fetched from the packet.
	markRegUnknown(&regs[0])
	return nil
}
