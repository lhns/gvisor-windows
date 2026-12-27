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

// ALU transfer functions on scalars. Port of scalar_alu and the
// scalar{32,}_min_max_* functions of kernel/bpf/verifier.c at Linux
// a79543c1. Signed division and modulo, high multiplication and the
// sign-extending moves are cpu v4 and never get here.

import (
	"math"

	"gvisor.dev/gvisor/pkg/ebpf"
)

func scalarStepMul(dst, src *scalar) {
	if src.varOff.IsConst() {
		scalarStepScale(dst, int64(src.varOff.Value))
	} else {
		scalarStepReset(dst)
	}
}

func scalarStepLsh(dst, src *scalar) {
	amount := src.varOff.Value
	if src.varOff.IsConst() && amount < 64 {
		scalarStepScale(dst, int64(uint64(1)<<amount))
	} else {
		scalarStepReset(dst)
	}
}

func scalar32MinMaxSub(dst, src *scalar) { dst.r32 = cnum32Sub(dst.r32, src.r32) }
func scalarMinMaxSub(dst, src *scalar)   { dst.r64 = cnum64Sub(dst.r64, src.r64) }

func min4S32(a [4]int32) (lo, hi int32) {
	lo, hi = a[0], a[0]
	for _, v := range a[1:] {
		lo, hi = min(lo, v), max(hi, v)
	}
	return
}

func min4S64(a [4]int64) (lo, hi int64) {
	lo, hi = a[0], a[0]
	for _, v := range a[1:] {
		lo, hi = min(lo, v), max(hi, v)
	}
	return
}

func scalar32MinMaxMul(dst, src *scalar) {
	smin, smax := dst.r32.smin(), dst.r32.smax()
	umin, umax := dst.r32.umin(), dst.r32.umax()

	var o1, o2 bool
	umax, o1 = mulOverflowU32(umax, src.r32.umax())
	umin, o2 = mulOverflowU32(umin, src.r32.umin())
	if o1 || o2 {
		// Overflow possible, we know nothing.
		umin, umax = 0, math.MaxUint32
	}
	var prod [4]int32
	var ov [4]bool
	prod[0], ov[0] = mulOverflowS32(smin, src.r32.smin())
	prod[1], ov[1] = mulOverflowS32(smin, src.r32.smax())
	prod[2], ov[2] = mulOverflowS32(smax, src.r32.smin())
	prod[3], ov[3] = mulOverflowS32(smax, src.r32.smax())
	if ov[0] || ov[1] || ov[2] || ov[3] {
		smin, smax = math.MinInt32, math.MaxInt32
	} else {
		smin, smax = min4S32(prod)
	}
	dst.r32 = cnum32Intersect(cnum32FromURange(umin, umax), cnum32FromSRange(smin, smax))
}

func scalarMinMaxMul(dst, src *scalar) {
	smin, smax := dst.r64.smin(), dst.r64.smax()
	umin, umax := dst.r64.umin(), dst.r64.umax()

	var o1, o2 bool
	umax, o1 = mulOverflowU64(umax, src.r64.umax())
	umin, o2 = mulOverflowU64(umin, src.r64.umin())
	if o1 || o2 {
		umin, umax = 0, math.MaxUint64
	}
	var prod [4]int64
	var ov [4]bool
	prod[0], ov[0] = mulOverflowS64(smin, src.r64.smin())
	prod[1], ov[1] = mulOverflowS64(smin, src.r64.smax())
	prod[2], ov[2] = mulOverflowS64(smax, src.r64.smin())
	prod[3], ov[3] = mulOverflowS64(smax, src.r64.smax())
	if ov[0] || ov[1] || ov[2] || ov[3] {
		smin, smax = math.MinInt64, math.MaxInt64
	} else {
		smin, smax = min4S64(prod)
	}
	dst.r64 = cnum64Intersect(cnum64FromURange(umin, umax), cnum64FromSRange(smin, smax))
}

func orOne[T uint32 | uint64](v T) T {
	if v == 0 {
		return 1
	}
	return v
}

func scalar32MinMaxUdiv(dst, src *scalar) {
	srcMin, srcMax := src.r32.umin(), src.r32.umax() // srcMax isn't 0
	// The largest divisor gives the smallest result, but for x / 0 = 0.
	var lo uint32
	if srcMin != 0 {
		lo = dst.r32.umin() / srcMax
	}
	dst.r32 = cnum32FromURange(lo, dst.r32.umax()/orOne(srcMin))
	resetScalar64AndTnum(dst)
}

func scalarMinMaxUdiv(dst, src *scalar) {
	srcMin, srcMax := src.r64.umin(), src.r64.umax()
	var lo uint64
	if srcMin != 0 {
		lo = dst.r64.umin() / srcMax
	}
	dst.r64 = cnum64FromURange(lo, dst.r64.umax()/orOne(srcMin))
	resetScalar32AndTnum(dst)
}

func scalar32MinMaxUmod(dst, src *scalar) {
	srcMin, srcMax := src.r32.umin(), src.r32.umax()
	// If dst_umax < src_min, the result remains unchanged.
	if dst.r32.umax() < srcMin {
		return
	}
	// The result is below the divisor and not above x, and x % 0 = x.
	hi := uint32(math.MaxUint32)
	if srcMin != 0 {
		hi = srcMax - 1
	}
	dst.r32 = cnum32FromURange(0, min(dst.r32.umax(), hi))
	resetScalar64AndTnum(dst)
}

func scalarMinMaxUmod(dst, src *scalar) {
	srcMin, srcMax := src.r64.umin(), src.r64.umax()
	if dst.r64.umax() < srcMin {
		return
	}
	hi := uint64(math.MaxUint64)
	if srcMin != 0 {
		hi = srcMax - 1
	}
	dst.r64 = cnum64FromURange(0, min(dst.r64.umax(), hi))
	resetScalar32AndTnum(dst)
}

func scalar32MinMaxAnd(dst, src *scalar) {
	srcKnown := ebpf.TnumSubregIsConst(src.varOff)
	dstKnown := ebpf.TnumSubregIsConst(dst.varOff)
	var32Off := ebpf.TnumSubreg(dst.varOff)
	umaxVal := src.r32.umax()

	if srcKnown && dstKnown {
		markScalar32Known(dst, var32Off.Value)
		return
	}
	// The minimum comes from var_off (bitwise); the maximum is the minimum
	// of the operands' maxima.
	dst.r32 = cnum32FromURange(uint32(var32Off.Value), min(dst.r32.umax(), umaxVal))
}

func scalarMinMaxAnd(dst, src *scalar) {
	srcKnown := src.varOff.IsConst()
	dstKnown := dst.varOff.IsConst()
	umaxVal := src.r64.umax()

	if srcKnown && dstKnown {
		scalarSetConst(dst, dst.varOff.Value)
		return
	}
	dst.r64 = cnum64FromURange(dst.varOff.Value, min(dst.r64.umax(), umaxVal))
	// We may learn something more from the var_off.
	updateScalarBounds(dst)
}

func scalar32MinMaxOr(dst, src *scalar) {
	srcKnown := ebpf.TnumSubregIsConst(src.varOff)
	dstKnown := ebpf.TnumSubregIsConst(dst.varOff)
	var32Off := ebpf.TnumSubreg(dst.varOff)
	uminVal := src.r32.umin()

	if srcKnown && dstKnown {
		markScalar32Known(dst, var32Off.Value)
		return
	}
	// The maximum comes from var_off, the minimum is the maximum of the
	// operands' minima.
	dst.r32 = cnum32FromURange(max(dst.r32.umin(), uminVal), uint32(var32Off.Value|var32Off.Mask))
}

func scalarMinMaxOr(dst, src *scalar) {
	srcKnown := src.varOff.IsConst()
	dstKnown := dst.varOff.IsConst()
	uminVal := src.r64.umin()

	if srcKnown && dstKnown {
		scalarSetConst(dst, dst.varOff.Value)
		return
	}
	dst.r64 = cnum64FromURange(max(dst.r64.umin(), uminVal), dst.varOff.Value|dst.varOff.Mask)
	updateScalarBounds(dst)
}

func scalar32MinMaxXor(dst, src *scalar) {
	srcKnown := ebpf.TnumSubregIsConst(src.varOff)
	dstKnown := ebpf.TnumSubregIsConst(dst.varOff)
	var32Off := ebpf.TnumSubreg(dst.varOff)

	if srcKnown && dstKnown {
		markScalar32Known(dst, var32Off.Value)
		return
	}
	dst.r32 = cnum32FromURange(uint32(var32Off.Value), uint32(var32Off.Value|var32Off.Mask))
}

func scalarMinMaxXor(dst, src *scalar) {
	srcKnown := src.varOff.IsConst()
	dstKnown := dst.varOff.IsConst()

	if srcKnown && dstKnown {
		// dst.varOff.Value has been updated earlier.
		scalarSetConst(dst, dst.varOff.Value)
		return
	}
	dst.r64 = cnum64FromURange(dst.varOff.Value, dst.varOff.Value|dst.varOff.Mask)
}

// scalar32MinMaxLshRange is __scalar32_min_max_lsh.
func scalar32MinMaxLshRange(dst *scalar, uminVal, umaxVal uint64) {
	// If we might shift our top bit out, then we know nothing.
	if umaxVal > 31 || uint64(dst.r32.umax()) > uint64(1)<<(31-umaxVal) {
		dst.r32 = cnum32FromURange(0, math.MaxUint32)
	} else {
		dst.r32 = cnum32FromURange(dst.r32.umin()<<uminVal, dst.r32.umax()<<umaxVal)
	}
}

func scalar32MinMaxLsh(dst, src *scalar) {
	umaxVal := uint64(src.r32.umax())
	uminVal := uint64(src.r32.umin())
	// u32 alu operation will zext upper bits.
	subreg := ebpf.TnumSubreg(dst.varOff)

	scalar32MinMaxLshRange(dst, uminVal, umaxVal)
	dst.varOff = ebpf.TnumSubreg(ebpf.TnumLshift(subreg, uint8(uminVal)))
	// Mark reg64 bounds as unknown so that they are picked up from the
	// tnum and zext later.
	markScalar64Unbounded(dst)
	updateScalar32Bounds(dst)
}

// scalar64MinMaxLshRange is __scalar64_min_max_lsh.
func scalar64MinMaxLshRange(dst *scalar, uminVal, umaxVal uint64) {
	var u, s cnum64
	// Special case <<32: a common pattern to sign extend a subreg is
	// <<32 s>>32.
	if uminVal == 32 && umaxVal == 32 {
		s = cnum64FromSRange(int64(dst.r32.smin())<<32, int64(dst.r32.smax())<<32)
	} else {
		s = cnum64Unbounded
	}
	if dst.r64.umax() > uint64(1)<<(63-umaxVal) {
		u = cnum64Unbounded
	} else {
		u = cnum64FromURange(dst.r64.umin()<<uminVal, dst.r64.umax()<<umaxVal)
	}
	dst.r64 = cnum64Intersect(u, s)
}

func scalarMinMaxLsh(dst, src *scalar) {
	umaxVal := src.r64.umax()
	uminVal := src.r64.umin()

	// The 64-bit calculation uses the unshifted 32-bit bounds: first.
	scalar64MinMaxLshRange(dst, uminVal, umaxVal)
	scalar32MinMaxLshRange(dst, uminVal, umaxVal)

	dst.varOff = ebpf.TnumLshift(dst.varOff, uint8(uminVal))
	updateScalarBounds(dst)
}

func scalar32MinMaxRsh(dst, src *scalar) {
	subreg := ebpf.TnumSubreg(dst.varOff)
	umaxVal := src.r32.umax()
	uminVal := src.r32.umin()

	dst.varOff = ebpf.TnumRshift(subreg, uint8(uminVal))
	dst.r32 = cnum32FromURange(dst.r32.umin()>>umaxVal, dst.r32.umax()>>uminVal)

	markScalar64Unbounded(dst)
	updateScalar32Bounds(dst)
}

func scalarMinMaxRsh(dst, src *scalar) {
	umaxVal := src.r64.umax()
	uminVal := src.r64.umin()

	dst.varOff = ebpf.TnumRshift(dst.varOff, uint8(uminVal))
	dst.r64 = cnum64FromURange(dst.r64.umin()>>umaxVal, dst.r64.umax()>>uminVal)

	// ALU32 bounds depend on the bits shifted in: recalculate from the tnum.
	markScalar32Unbounded(dst)
	updateScalarBounds(dst)
}

func scalar32MinMaxArsh(dst, src *scalar) {
	uminVal, umaxVal := src.r32.umin(), src.r32.umax()
	known := cnum32FromTnum(dst.varOff)
	smin := max(dst.r32.smin(), known.smin())
	smax := min(dst.r32.smax(), known.smax())

	// A larger count brings the result closer to 0, or to -1.
	var lo, hi int32
	if smin < 0 {
		lo = smin >> uminVal
	} else {
		lo = smin >> umaxVal
	}
	if smax < 0 {
		hi = smax >> umaxVal
	} else {
		hi = smax >> uminVal
	}
	dst.r32 = cnum32FromSRange(lo, hi)
	dst.varOff = ebpf.TnumArshift(ebpf.TnumSubreg(dst.varOff), uint8(uminVal), 32)

	markScalar64Unbounded(dst)
	updateScalar32Bounds(dst)
}

func scalarMinMaxArsh(dst, src *scalar) {
	uminVal, umaxVal := src.r64.umin(), src.r64.umax()
	known := cnum64FromTnum(dst.varOff)
	smin := max(dst.r64.smin(), known.smin())
	smax := min(dst.r64.smax(), known.smax())

	var lo, hi int64
	if smin < 0 {
		lo = smin >> uminVal
	} else {
		lo = smin >> umaxVal
	}
	if smax < 0 {
		hi = smax >> umaxVal
	} else {
		hi = smax >> uminVal
	}
	dst.r64 = cnum64FromSRange(lo, hi)
	dst.varOff = ebpf.TnumArshift(dst.varOff, uint8(uminVal), 64)

	markScalar32Unbounded(dst)
	updateScalarBounds(dst)
}

// scalarByteSwap is scalar_byte_swap (little-endian host).
func scalarByteSwap(dst *scalar, insn *ebpf.Insn) {
	alu64 := insn.Op&7 == ebpf.ClassALU64
	toLE := insn.Op&ebpf.SrcX == ebpf.EndToLE
	// Swap if alu64, or when converting to the other endianness.
	needBswap := alu64 || !toLE
	if needBswap {
		switch insn.Imm {
		case 16:
			dst.varOff = ebpf.TnumBswap16(dst.varOff)
		case 32:
			dst.varOff = ebpf.TnumBswap32(dst.varOff)
		case 64:
			dst.varOff = ebpf.TnumBswap64(dst.varOff)
		}
		// Byteswap scrambles the range: bounds are re-derived from the tnum.
		markScalarUnbounded(dst)
		scalarStepReset(dst)
	}
	// For bswap16/32, truncate dst to the swapped size.
	if insn.Imm == 16 || insn.Imm == 32 {
		coerceScalarToSize(dst, int(insn.Imm)/8)
	}
}

// isSafeToComputeDstRegRange is is_safe_to_compute_dst_reg_range.
func isSafeToComputeDstRegRange(insn *ebpf.Insn, src *scalar) bool {
	bitness := uint64(32)
	if insn.Op&7 == ebpf.ClassALU64 {
		bitness = 64
	}
	var srcIsConst bool
	if bitness == 32 {
		srcIsConst = ebpf.TnumSubregIsConst(src.varOff) && src.r32.smin() == src.r32.smax() &&
			src.r32.umin() == src.r32.umax()
	} else {
		srcIsConst = src.varOff.IsConst() && src.r64.smin() == src.r64.smax() &&
			src.r64.umin() == src.r64.umax()
	}
	switch insn.Op & 0xf0 {
	case ebpf.OpMOV, ebpf.OpADD, ebpf.OpSUB, ebpf.OpNEG, ebpf.OpAND, ebpf.OpXOR, ebpf.OpOR,
		ebpf.OpMUL, ebpf.OpEND:
		return true
	case ebpf.OpDIV, ebpf.OpMOD:
		return srcIsConst || insn.Off == 0
	case ebpf.OpLSH, ebpf.OpRSH, ebpf.OpARSH:
		// Shifts of 32 or 64 and more, or by a negative number, are undefined.
		return src.r64.umax() < bitness
	}
	return false
}

// scalarAlu is scalar_alu: dst = dst <op> src, the transfer function of the
// ALU insn. src can't be dst. NEG and END ignore its value: any valid scalar
// will do. The 64-bit arithmetic is also used for 32-bit ops, so shifts need
// extra checks in the 32-bit case.
func scalarAlu(dst, src *scalar, insn *ebpf.Insn) {
	opcode := insn.Op & 0xf0
	alu32 := insn.Op&7 != ebpf.ClassALU64
	var tmp scalar

	if !isSafeToComputeDstRegRange(insn, src) {
		scalarSetUnknown(dst)
		goto out
	}
	// The count of a shift is a range: a bit of dst can end up in more than
	// one place.
	if (opcode == ebpf.OpLSH || opcode == ebpf.OpRSH || opcode == ebpf.OpARSH) &&
		src.r64.umin() != src.r64.umax() {
		dst.varOff = ebpf.TnumUnknown
	}
	switch opcode {
	case ebpf.OpMOV:
		*dst = *src
	case ebpf.OpADD:
		scalarAdd(dst, dst, src)
	case ebpf.OpSUB:
		scalar32MinMaxSub(dst, src)
		scalarMinMaxSub(dst, src)
		dst.varOff = ebpf.TnumSub(dst.varOff, src.varOff)
		scalarStepReset(dst)
	case ebpf.OpNEG:
		tmp = *dst
		scalarSetConst(dst, 0)
		scalar32MinMaxSub(dst, &tmp)
		scalarMinMaxSub(dst, &tmp)
		dst.varOff = ebpf.TnumNeg(tmp.varOff)
		scalarStepReset(dst)
	case ebpf.OpMUL:
		scalarStepMul(dst, src)
		dst.varOff = ebpf.TnumMul(dst.varOff, src.varOff)
		scalar32MinMaxMul(dst, src)
		scalarMinMaxMul(dst, src)
	case ebpf.OpDIV:
		// BPF div specification: x / 0 = 0.
		if (alu32 && src.r32.umax() == 0) || (!alu32 && src.r64.umax() == 0) {
			scalarSetConst(dst, 0)
			break
		}
		if alu32 {
			scalar32MinMaxUdiv(dst, src)
		} else {
			scalarMinMaxUdiv(dst, src)
		}
		scalarStepReset(dst)
	case ebpf.OpMOD:
		// BPF mod specification: x % 0 = x.
		if (alu32 && src.r32.umax() == 0) || (!alu32 && src.r64.umax() == 0) {
			break
		}
		if alu32 {
			scalar32MinMaxUmod(dst, src)
		} else {
			scalarMinMaxUmod(dst, src)
		}
		scalarStepReset(dst)
	case ebpf.OpAND:
		cleared := (dst.varOff.Value | dst.varOff.Mask) &^ src.varOff.Value
		tmp = *dst
		dst.varOff = ebpf.TnumAnd(dst.varOff, src.varOff)
		scalar32MinMaxAnd(dst, src)
		scalarMinMaxAnd(dst, src)
		scalarStepReset(dst)
		// If no bit is cleared, the old ranges hold too. A part from
		// maybe_fork_scalars() can have no value.
		if uint32(cleared) == 0 && !scalarIsEmpty(&tmp) {
			bits := uint32(64)
			if cleared != 0 {
				bits = 32
			}
			scalarIntersect(dst, &tmp, bits)
		}
	case ebpf.OpOR:
		dst.varOff = ebpf.TnumOr(dst.varOff, src.varOff)
		scalar32MinMaxOr(dst, src)
		scalarMinMaxOr(dst, src)
		scalarStepReset(dst)
	case ebpf.OpXOR:
		dst.varOff = ebpf.TnumXor(dst.varOff, src.varOff)
		scalar32MinMaxXor(dst, src)
		scalarMinMaxXor(dst, src)
		scalarStepReset(dst)
	case ebpf.OpLSH:
		scalarStepLsh(dst, src)
		if alu32 {
			scalar32MinMaxLsh(dst, src)
		} else {
			scalarMinMaxLsh(dst, src)
		}
	case ebpf.OpRSH:
		if alu32 {
			scalar32MinMaxRsh(dst, src)
		} else {
			scalarMinMaxRsh(dst, src)
		}
		scalarStepReset(dst)
	case ebpf.OpARSH:
		if alu32 {
			scalar32MinMaxArsh(dst, src)
		} else {
			scalarMinMaxArsh(dst, src)
		}
		scalarStepReset(dst)
	case ebpf.OpEND:
		scalarByteSwap(dst, insn)
		scalarStepReset(dst)
	}

out:
	// ALU32 ops are zero extended into the 64-bit register; BPF_END
	// handled its truncation itself (le64 is an ALU op that must not zext).
	if alu32 && opcode != ebpf.OpEND {
		scalarZext32(dst)
	}
	scalarBoundsSync(dst)
}
