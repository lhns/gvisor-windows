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
	"math/bits"

	"gvisor.dev/gvisor/pkg/ebpf/ctx"
)

// The scalar semantics of ___bpf_prog_run in kernel/bpf/core.c at Linux
// a79543c1, together with the fixups the verifier applies in
// do_misc_fixups: division by zero gives 0, modulo by zero leaves the
// destination (zero-extended for 32-bit), shift counts are masked to the
// operand width, and 32-bit results are zero-extended.

// aluOp computes "a op b" for the ALU/ALU64 operations other than MOV and
// END. ok is false for an unknown operation.
func aluOp(op uint8, is64 bool, a, b uint64) (v uint64, ok bool) {
	if is64 {
		switch op {
		case OpADD:
			return a + b, true
		case OpSUB:
			return a - b, true
		case OpMUL:
			return a * b, true
		case OpDIV:
			if b == 0 {
				return 0, true
			}
			return a / b, true
		case OpMOD:
			if b == 0 {
				return a, true
			}
			return a % b, true
		case OpOR:
			return a | b, true
		case OpAND:
			return a & b, true
		case OpXOR:
			return a ^ b, true
		case OpLSH:
			return a << (b & 63), true
		case OpRSH:
			return a >> (b & 63), true
		case OpARSH:
			return uint64(int64(a) >> (b & 63)), true
		case OpNEG:
			return -a, true
		}
		return 0, false
	}
	x, y := uint32(a), uint32(b)
	switch op {
	case OpADD:
		return uint64(x + y), true
	case OpSUB:
		return uint64(x - y), true
	case OpMUL:
		return uint64(x * y), true
	case OpDIV:
		if y == 0 {
			return 0, true
		}
		return uint64(x / y), true
	case OpMOD:
		if y == 0 {
			return uint64(x), true
		}
		return uint64(x % y), true
	case OpOR:
		return uint64(x | y), true
	case OpAND:
		return uint64(x & y), true
	case OpXOR:
		return uint64(x ^ y), true
	case OpLSH:
		return uint64(x << (y & 31)), true
	case OpRSH:
		return uint64(x >> (y & 31)), true
	case OpARSH:
		return uint64(uint32(int32(x) >> (y & 31))), true
	case OpNEG:
		return uint64(-x), true
	}
	return 0, false
}

// endianConv is BPF_END: it converts the low width bits of v to or from big
// endian (toBE) on the little-endian hosts the Sentry runs on; to little
// endian only truncates. ok is false for a width other than 16, 32 or 64.
func endianConv(v uint64, width int32, toBE bool) (r uint64, ok bool) {
	switch width {
	case 16:
		if toBE {
			return uint64(bits.ReverseBytes16(uint16(v))), true
		}
		return uint64(uint16(v)), true
	case 32:
		if toBE {
			return uint64(bits.ReverseBytes32(uint32(v))), true
		}
		return uint64(uint32(v)), true
	case 64:
		if toBE {
			return bits.ReverseBytes64(v), true
		}
		return v, true
	}
	return 0, false
}

// cond is the comparison of a conditional jump (COND_JMP in core.c); is32
// selects JMP32.
func cond(op uint8, is32 bool, a, b uint64) bool {
	if is32 {
		x, y := uint32(a), uint32(b)
		switch op {
		case OpJEQ:
			return x == y
		case OpJNE:
			return x != y
		case OpJGT:
			return x > y
		case OpJGE:
			return x >= y
		case OpJLT:
			return x < y
		case OpJLE:
			return x <= y
		case OpJSET:
			return x&y != 0
		case OpJSGT:
			return int32(x) > int32(y)
		case OpJSGE:
			return int32(x) >= int32(y)
		case OpJSLT:
			return int32(x) < int32(y)
		case OpJSLE:
			return int32(x) <= int32(y)
		}
		return false
	}
	switch op {
	case OpJEQ:
		return a == b
	case OpJNE:
		return a != b
	case OpJGT:
		return a > b
	case OpJGE:
		return a >= b
	case OpJLT:
		return a < b
	case OpJLE:
		return a <= b
	case OpJSET:
		return a&b != 0
	case OpJSGT:
		return int64(a) > int64(b)
	case OpJSGE:
		return int64(a) >= int64(b)
	case OpJSLT:
		return int64(a) < int64(b)
	case OpJSLE:
		return int64(a) <= int64(b)
	}
	return false
}

// reg is a register: a value and what it is. For a pointer, v is the offset
// in region region of the run's region table (for MapPtr, region is the
// index into Code.Maps).
type reg struct {
	v      uint64
	kind   ctx.Kind
	region uint16
}

// synth is the scalar a register has when it is used as data: itself for a
// scalar, for a pointer a fixed base per (kind, region) plus the offset. It
// has no relation to any Sentry address. It must never be given a real
// address: the value is built only from (kind, region index, offset), so
// nothing of the Sentry's memory layout can reach a program's result, a map or
// the context (TestSyntheticPointersIgnoreBackingAddresses).
func synth(r reg) uint64 {
	if r.kind == ctx.Scalar {
		return r.v
	}
	return (uint64(r.kind)+1)<<48 + uint64(r.region)<<32 + r.v
}

// samePtrRegion reports whether a and b are pointers into the same region,
// so that their offsets compare and subtract. The packet's data, data_end and
// data_meta are one region.
func samePtrRegion(a, b reg) bool {
	return a.kind != ctx.Scalar && b.kind != ctx.Scalar && a.region == b.region && ptrGroup(a.kind) == ptrGroup(b.kind)
}

func ptrGroup(k ctx.Kind) ctx.Kind {
	if k == ctx.PacketEnd || k == ctx.PacketMeta {
		return ctx.Packet
	}
	return k
}
