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
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// Decode turns raw instructions into Insns without verifying anything beyond
// the encoding: slot i is raw instruction i, and the second slot of an
// LD_IMM64 is kept as a Pad slot. An LD_IMM64 whose second slot is missing or
// is not (code, registers, offset all zero) is EINVAL, as are a nonzero offset
// in the first slot: resolve_pseudo_ldimm64 (Linux a79543c1). Register numbers, offsets and opcodes are the verifier's to
// check; Aux stays zero.
func Decode(raw []linux.EBPFInstruction) ([]Insn, error) {
	out := make([]Insn, len(raw))
	for i := 0; i < len(raw); i++ {
		r := &raw[i]
		out[i] = Insn{
			Op:  r.Code,
			Dst: r.Registers & 0xf,
			Src: r.Registers >> 4,
			Off: r.Offset,
			Imm: r.Immediate,
		}
		if r.Code != ClassLD|ModeIMM|SizeDW {
			continue
		}
		// resolve_pseudo_ldimm64: the second slot is all zero but imm, and
		// the first has no offset.
		if i == len(raw)-1 {
			return nil, linuxerr.EINVAL
		}
		next := &raw[i+1]
		if next.Code != 0 || next.Registers != 0 || next.Offset != 0 || r.Offset != 0 {
			return nil, linuxerr.EINVAL
		}
		out[i].Imm64 = uint64(uint32(r.Immediate)) | uint64(uint32(next.Immediate))<<32
		out[i+1] = Insn{
			Imm: next.Immediate,
			Pad: true,
		}
		i++
	}
	return out, nil
}
