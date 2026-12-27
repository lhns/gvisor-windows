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

package ebpf

import (
	"encoding/binary"
	"sync/atomic"
	"unsafe"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
)

// Memory instructions and the helpers.Env the interpreter gives helpers.
// Every access resolves the base register's tag to a region and checks the
// region's permission and bounds; a failed check returns a reason that
// aborts the run.

// mapPerm is the access a program has to a map's values (BPF_F_RDONLY_PROG
// and BPF_F_WRONLY_PROG).
func mapPerm(flags uint32) uint8 {
	perm := uint8(permRW)
	if flags&linux.BPF_F_RDONLY_PROG != 0 {
		perm &^= permW
	}
	if flags&linux.BPF_F_WRONLY_PROG != 0 {
		perm &^= permR
	}
	return perm
}

func maskOf(size uint64) uint64 {
	if size >= 8 {
		return ^uint64(0)
	}
	return 1<<(size*8) - 1
}

func loadN(m []byte, size uint64) uint64 {
	switch size {
	case 1:
		return uint64(m[0])
	case 2:
		return uint64(binary.NativeEndian.Uint16(m))
	case 4:
		return uint64(binary.NativeEndian.Uint32(m))
	}
	return binary.NativeEndian.Uint64(m)
}

func storeN(m []byte, size, v uint64) {
	switch size {
	case 1:
		m[0] = byte(v)
	case 2:
		binary.NativeEndian.PutUint16(m, uint16(v))
	case 4:
		binary.NativeEndian.PutUint32(m, uint32(v))
	default:
		binary.NativeEndian.PutUint64(m, v)
	}
}

// slotMask is the spilled-bits mask of the stack slots that [addr,
// addr+size) touches (size > 0).
func slotMask(addr, size uint64) uint64 {
	first := addr >> 3
	n := (addr+size-1)>>3 - first + 1
	return (uint64(1)<<n - 1) << first
}

// span returns the size bytes at b + off of the memory-backed region b
// points into, if the region has the permissions need and they are in
// bounds.
func (s *runState) span(b reg, off int16, size uint64, need uint8) ([]byte, bool) {
	if int(b.region) >= len(s.regions) {
		return nil, false
	}
	r := &s.regions[b.region]
	if r.kind != b.kind || r.perm&need != need {
		return nil, false
	}
	addr := b.v + uint64(int64(off))
	n := uint64(len(r.mem))
	if size > n || addr > n-size {
		return nil, false
	}
	return r.mem[addr : addr+size : addr+size], true
}

// ringRegion returns the live ringbuf record region b points into.
func (s *runState) ringRegion(b reg) (*region, bool) {
	if int(b.region) >= len(s.regions) {
		return nil, false
	}
	r := &s.regions[b.region]
	if r.kind != ctx.RingbufRecord || b.kind != ctx.RingbufRecord || r.perm == 0 {
		return nil, false
	}
	return r, true
}

// ringOff checks [b+off, b+off+size) against the record's length.
func ringOff(r *region, b reg, off int16, size uint64) (uint32, bool) {
	addr := b.v + uint64(int64(off))
	l := uint64(r.rec.Len)
	if size > l || addr > l-size {
		return 0, false
	}
	return uint32(addr), true
}

func (s *runState) newRegion(r region) (uint16, bool) {
	if len(s.regions) >= maxRegions {
		return 0, false
	}
	s.regions = append(s.regions, r)
	return uint16(len(s.regions) - 1), true
}

// ldx is LDX|MEM.
func (s *runState) ldx(in *Insn) string {
	if in.Dst&15 == RegFP {
		return "write to the frame pointer"
	}
	b := s.regs[in.Src&15]
	size := sizeOf[(in.Op>>3)&3]
	var out reg
	switch b.kind {
	case ctx.Stack, ctx.MapValue, ctx.Packet:
		m, ok := s.span(b, in.Off, size, permR)
		if !ok {
			return "load outside the region or without read permission"
		}
		out.v = loadN(m, size)
		if b.kind == ctx.Stack && size == 8 {
			// Only an exact 8-byte fill of a spilled slot restores the pointer.
			if addr := b.v + uint64(int64(in.Off)); addr&7 == 0 && s.spilled>>(addr>>3)&1 != 0 {
				t := s.stag[addr>>3]
				out.kind, out.region = t.kind, t.region
			}
		}
	case ctx.CtxPtr:
		if in.Aux.CtxField == 0 || b.v != 0 || s.cx == nil {
			return "context load not through a verified field"
		}
		v := s.cx.Load(ctx.FieldID(in.Aux.CtxField))
		switch k := in.Aux.CtxKind; k {
		case ctx.Scalar:
			out.v = v >> (uint(in.Aux.CtxShift) * 8) & maskOf(size)
		case ctx.Packet, ctx.PacketEnd, ctx.PacketMeta:
			out = reg{v: v & maskOf(size), kind: k, region: regionPacket}
		case ctx.SockCommon, ctx.Socket:
			// The socket pointer has no region; NULL is the scalar 0.
			if v = v & maskOf(size); v != 0 {
				out = reg{v: v, kind: k}
			}
		default:
			return "context field of an unexpected kind"
		}
	case ctx.SockCommon, ctx.Socket:
		// A load through the context's socket: never memory.
		sc, ok := s.cx.(ctx.SockContext)
		if in.Aux.CtxField == 0 || !ok {
			return "socket load not through a verified field"
		}
		out.v = sc.LoadSock(ctx.FieldID(in.Aux.CtxField)) >> (uint(in.Aux.CtxShift) * 8) & maskOf(size)
	case ctx.RingbufRecord:
		r, ok := s.ringRegion(b)
		if !ok {
			return "load from a released or unknown ringbuf record"
		}
		off, ok := ringOff(r, b, in.Off, size)
		if !ok {
			return "load outside the ringbuf record"
		}
		if err := r.rb.RecordRead(r.rec, off, s.tmp[:size]); err != nil {
			return "ringbuf record read failed"
		}
		out.v = loadN(s.tmp[:size], size)
	default:
		return "load through a non-pointer"
	}
	s.regs[in.Dst&15] = out
	return ""
}

// store is ST|MEM (src is the immediate) and STX|MEM.
func (s *runState) store(in *Insn, src reg) string {
	b := s.regs[in.Dst&15]
	size := sizeOf[(in.Op>>3)&3]
	switch b.kind {
	case ctx.Stack, ctx.MapValue, ctx.Packet:
		m, ok := s.span(b, in.Off, size, permW)
		if !ok {
			return "store outside the region or without write permission"
		}
		if b.kind != ctx.Stack {
			storeN(m, size, synth(src))
			return ""
		}
		addr := b.v + uint64(int64(in.Off))
		if size == 8 && addr&7 == 0 && src.kind != ctx.Scalar {
			// A spill: the slot keeps the pointer's tag. The bytes hold the
			// offset, which a partial read sees as data.
			storeN(m, 8, src.v)
			s.spilled |= 1 << (addr >> 3)
			s.stag[addr>>3] = slotTag{kind: src.kind, region: src.region}
			return ""
		}
		storeN(m, size, synth(src))
		s.spilled &^= slotMask(addr, size)
	case ctx.CtxPtr:
		if in.Aux.CtxField == 0 || b.v != 0 || s.cx == nil {
			return "context store not through a verified field"
		}
		f := ctx.FieldID(in.Aux.CtxField)
		v := synth(src) & maskOf(size)
		if sh := uint(in.Aux.CtxShift) * 8; size < 4 || sh != 0 {
			// A narrow store (__sk_buff.cb): merge into the field.
			m := maskOf(size) << sh
			v = s.cx.Load(f)&^m | v<<sh&m
		}
		if !s.cx.Store(f, v) {
			s.storeRefused = true
			return "context store refused"
		}
	case ctx.RingbufRecord:
		r, ok := s.ringRegion(b)
		if !ok {
			return "store to a released or unknown ringbuf record"
		}
		off, ok := ringOff(r, b, in.Off, size)
		if !ok {
			return "store outside the ringbuf record"
		}
		storeN(s.tmp[:size], size, synth(src))
		if err := r.rb.RecordWrite(r.rec, off, s.tmp[:size]); err != nil {
			return "ringbuf record write failed"
		}
	default:
		return "store through a non-pointer"
	}
	return ""
}

// atomicAdd is STX|ATOMIC with BPF_ADD (no fetch), 32 and 64 bit. Other
// atomic operations never verify (accepted deviation, ADR 0079).
func (s *runState) atomicAdd(in *Insn) string {
	if in.Imm != atomicAddImm {
		return "atomic operation other than add"
	}
	if sz := in.Op & 0x18; sz != SizeW && sz != SizeDW {
		return "atomic add of a size other than 32 or 64 bits"
	}
	size := sizeOf[(in.Op>>3)&3]
	b := s.regs[in.Dst&15]
	v := synth(s.regs[in.Src&15])
	switch b.kind {
	case ctx.MapValue:
		m, ok := s.span(b, in.Off, size, permRW)
		if !ok {
			return "atomic add outside the map value or without permission"
		}
		p := unsafe.Pointer(&m[0])
		if uintptr(p)&(uintptr(size)-1) != 0 {
			return "misaligned atomic add"
		}
		if size == 8 {
			atomic.AddUint64((*uint64)(p), v)
		} else {
			atomic.AddUint32((*uint32)(p), uint32(v))
		}
	case ctx.Stack:
		m, ok := s.span(b, in.Off, size, permRW)
		if !ok {
			return "atomic add outside the stack"
		}
		storeN(m, size, loadN(m, size)+v)
		s.spilled &^= slotMask(b.v+uint64(int64(in.Off)), size)
	default:
		return "atomic add to something other than a map value or the stack"
	}
	return ""
}

// atomicAddImm is the imm of a plain atomic add (BPF_ADD, no BPF_FETCH).
const atomicAddImm = 0x00

// ldImm64 is LD_IMM64, including the map loads.
func (s *runState) ldImm64(in *Insn, pc int) string {
	if in.Dst&15 == RegFP {
		return "write to the frame pointer"
	}
	dst := &s.regs[in.Dst&15]
	switch in.Src {
	case 0:
		*dst = reg{v: in.Imm64}
	case PseudoMapFD:
		idx := int(in.Aux.MapIdx) - 1
		if idx < 0 || idx >= len(s.code.Maps) {
			return "map load without a map"
		}
		*dst = reg{kind: ctx.MapPtr, region: uint16(idx)}
	case PseudoMapValue:
		idx := int(in.Aux.MapIdx) - 1
		if idx < 0 || idx >= len(s.code.Maps) || pc+1 >= len(s.code.Insns) {
			return "map value load without a map"
		}
		pm, ok := s.code.Maps[idx].(maps.ProgMap)
		if !ok {
			return "direct value access on a map without values"
		}
		// Key 0 of an array: the verifier only allows this on ARRAY.
		var key [8]byte
		ks := pm.Spec().KeySize
		if ks > uint32(len(key)) {
			return "direct value access on a map with a wide key"
		}
		mem := pm.LookupProg(key[:ks], s.cpu)
		if mem == nil {
			return "direct value access on a map without key 0"
		}
		v := s.mapValue(mem, mapPerm(pm.Flags()))
		if s.pending != "" {
			return s.pending
		}
		*dst = reg{v: uint64(int64(s.code.Insns[pc+1].Imm)), kind: ctx.MapValue, region: v.Region}
	default:
		return "unsupported pseudo LD_IMM64"
	}
	return ""
}

// ldAbs is LD_ABS and LD_IND, as bpf_gen_ld_abs lowers them: the offset is
// the 64-bit sum passed as an int to bpf_skb_load_helper_*, the result is the
// big-endian value, R1-R5 are clobbered, and bytes that are not there end the
// run with 0.
func (s *runState) ldAbs(in *Insn) (end bool, msg string) {
	if in.Op&0x18 == SizeDW {
		return false, "64-bit LD_ABS"
	}
	if r6 := s.regs[6]; r6.kind != ctx.CtxPtr || r6.v != 0 {
		return false, "LD_ABS without the context in R6"
	}
	off := in.Imm
	if in.Op&0xe0 == ModeIND {
		off = int32(synth(s.regs[in.Src&15]) + uint64(int64(in.Imm)))
	}
	size := sizeOf[(in.Op>>3)&3]
	buf := s.tmp[:size]
	if !s.loadPacket(off, buf) {
		return true, ""
	}
	var v uint64
	switch size {
	case 1:
		v = uint64(buf[0])
	case 2:
		v = uint64(binary.BigEndian.Uint16(buf))
	default:
		v = uint64(binary.BigEndian.Uint32(buf))
	}
	for i := 1; i <= 5; i++ {
		s.regs[i] = reg{}
	}
	s.regs[0] = reg{v: v}
	return false, ""
}

func (s *runState) loadPacket(off int32, buf []byte) bool {
	if s.loader != nil {
		return s.loader.LoadPacket(off, buf)
	}
	pkt := s.regions[regionPacket].mem
	if off < 0 || int64(off)+int64(len(buf)) > int64(len(pkt)) {
		return false
	}
	copy(buf, pkt[off:])
	return true
}

// helpers.Env.

var _ helpers.Env = (*runState)(nil)

// Read implements helpers.Env.
func (s *runState) Read(v helpers.Value, buf []byte) bool {
	b := reg{v: v.Val, kind: v.Kind, region: v.Region}
	switch v.Kind {
	case ctx.Stack, ctx.MapValue, ctx.Packet:
		m, ok := s.span(b, 0, uint64(len(buf)), permR)
		if !ok {
			return false
		}
		copy(buf, m)
		return true
	case ctx.RingbufRecord:
		r, ok := s.ringRegion(b)
		if !ok {
			return false
		}
		off, ok := ringOff(r, b, 0, uint64(len(buf)))
		return ok && r.rb.RecordRead(r.rec, off, buf) == nil
	}
	return false
}

// Write implements helpers.Env.
func (s *runState) Write(v helpers.Value, buf []byte) bool {
	b := reg{v: v.Val, kind: v.Kind, region: v.Region}
	switch v.Kind {
	case ctx.Stack, ctx.MapValue, ctx.Packet:
		m, ok := s.span(b, 0, uint64(len(buf)), permW)
		if !ok {
			return false
		}
		copy(m, buf)
		if v.Kind == ctx.Stack && len(buf) > 0 {
			s.spilled &^= slotMask(v.Val, uint64(len(buf)))
		}
		return true
	case ctx.RingbufRecord:
		r, ok := s.ringRegion(b)
		if !ok {
			return false
		}
		off, ok := ringOff(r, b, 0, uint64(len(buf)))
		return ok && r.rb.RecordWrite(r.rec, off, buf) == nil
	}
	return false
}

// Map implements helpers.Env.
func (s *runState) Map(v helpers.Value) (maps.Map, bool) {
	if v.Kind != ctx.MapPtr || int(v.Region) >= len(s.code.Maps) {
		return nil, false
	}
	return s.code.Maps[v.Region], true
}

// Ctx implements helpers.Env.
func (s *runState) Ctx() ctx.Context { return s.cx }

// CPU implements helpers.Env.
func (s *runState) CPU() int { return s.cpu }

// MapValue implements helpers.Env. A helper that finds the same value again
// (a lookup in a loop) gets the region it made last, so the table stays
// small.
func (s *runState) MapValue(m maps.Map, mem []byte) helpers.Value {
	return s.mapValue(mem, mapPerm(m.Flags()))
}

// Scratch implements helpers.Env: slices of one buffer that lives as long as
// the pooled run state, so a helper call does not allocate once it has grown.
func (s *runState) Scratch(n int) []byte {
	if s.scratchOff+n > len(s.scratch) {
		// Buffers handed out earlier in this call stay valid in the old array.
		s.scratch = make([]byte, max(2*len(s.scratch), n, 256))
		s.scratchOff = 0
	}
	b := s.scratch[s.scratchOff : s.scratchOff+n : s.scratchOff+n]
	s.scratchOff += n
	return b
}

func (s *runState) mapValue(mem []byte, perm uint8) helpers.Value {
	if len(mem) > 0 {
		for i := len(s.regions) - 1; i >= firstDynamic && i >= len(s.regions)-4; i-- {
			r := &s.regions[i]
			if r.kind == ctx.MapValue && r.perm == perm && len(r.mem) == len(mem) && &r.mem[0] == &mem[0] {
				return helpers.Value{Kind: ctx.MapValue, Region: uint16(i)}
			}
		}
	}
	i, ok := s.newRegion(region{kind: ctx.MapValue, perm: perm, mem: mem})
	if !ok {
		s.pending = "too many regions"
		return helpers.Value{}
	}
	return helpers.Value{Kind: ctx.MapValue, Region: i}
}

// Reserved implements helpers.Env.
func (s *runState) Reserved(rb maps.Ringbuf, rec maps.RingbufRecord) helpers.Value {
	i, ok := s.newRegion(region{kind: ctx.RingbufRecord, perm: permRW, rb: rb, rec: rec})
	if !ok {
		// The record would leak; discard it.
		rb.Submit(rec, true, 0)
		s.pending = "too many regions"
		return helpers.Value{}
	}
	s.outstanding++
	return helpers.Value{Kind: ctx.RingbufRecord, Region: i}
}

// Record implements helpers.Env. v must point at the start of a live record.
func (s *runState) Record(v helpers.Value) (maps.Ringbuf, maps.RingbufRecord, bool) {
	if v.Val != 0 {
		return nil, maps.RingbufRecord{}, false
	}
	r, ok := s.ringRegion(reg{v: v.Val, kind: v.Kind, region: v.Region})
	if !ok {
		return nil, maps.RingbufRecord{}, false
	}
	return r.rb, r.rec, true
}

// Release implements helpers.Env.
func (s *runState) Release(v helpers.Value) bool {
	if v.Val != 0 {
		return false
	}
	r, ok := s.ringRegion(reg{v: v.Val, kind: v.Kind, region: v.Region})
	if !ok {
		return false
	}
	r.perm = 0
	s.outstanding--
	return true
}
