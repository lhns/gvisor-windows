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
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

func rawInsn(code uint8, dst, src uint8, off int16, imm int32) linux.EBPFInstruction {
	return linux.EBPFInstruction{Code: code, Registers: dst&0xf | src<<4, Offset: off, Immediate: imm}
}

func TestDecodeFields(t *testing.T) {
	got, err := Decode([]linux.EBPFInstruction{
		rawInsn(ClassALU64|OpADD|SrcX, 1, 2, -3, -1),
		rawInsn(ClassJMP|OpEXIT, 0, 0, 0, 0),
	})
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d insns, want 2", len(got))
	}
	i := got[0]
	if i.Op != ClassALU64|OpADD|SrcX || i.Dst != 1 || i.Src != 2 || i.Off != -3 || i.Imm != -1 || i.Pad {
		t.Errorf("slot 0 decoded as %+v", i)
	}
	if i.Aux.Seen || i.Aux.Helper != nil || i.Aux.MapIdx != 0 || i.Aux.CtxField != 0 {
		t.Errorf("Decode set verifier annotations: %+v", i.Aux)
	}
}

func TestDecodeLdImm64(t *testing.T) {
	got, err := Decode([]linux.EBPFInstruction{
		rawInsn(ClassLD|ModeIMM|SizeDW, 3, PseudoMapFD, 0, 0x11223344),
		rawInsn(0, 0, 0, 0, 0x55667788),
		rawInsn(ClassJMP|OpEXIT, 0, 0, 0, 0),
	})
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d slots, want 3 (slot i is raw i)", len(got))
	}
	if got[0].Imm64 != 0x5566778811223344 || got[0].Dst != 3 || got[0].Src != PseudoMapFD || got[0].Pad {
		t.Errorf("first slot: %+v", got[0])
	}
	if !got[1].Pad || got[1].Imm != 0x55667788 {
		t.Errorf("second slot: %+v", got[1])
	}
	if got[2].Pad || got[2].Op != ClassJMP|OpEXIT {
		t.Errorf("slot after the pair: %+v", got[2])
	}

	// Negative halves.
	got, err = Decode([]linux.EBPFInstruction{
		rawInsn(ClassLD|ModeIMM|SizeDW, 0, 0, 0, -1),
		rawInsn(0, 0, 0, 0, -2),
	})
	if err != nil || got[0].Imm64 != 0xfffffffeffffffff {
		t.Errorf("negative halves: %#x, %v", got[0].Imm64, err)
	}
}

func TestDecodeRejects(t *testing.T) {
	ld := rawInsn(ClassLD|ModeIMM|SizeDW, 1, 0, 0, 1)
	for name, raw := range map[string][]linux.EBPFInstruction{
		"ld_imm64 is the last slot":    {rawInsn(ClassJMP|OpEXIT, 0, 0, 0, 0), ld},
		"ld_imm64 alone":               {ld},
		"second slot has an opcode":    {ld, rawInsn(ClassJMP|OpEXIT, 0, 0, 0, 0)},
		"second slot is a ld_imm64":    {ld, ld},
		"second slot is a nonzero mov": {ld, rawInsn(ClassALU64|OpMOV, 0, 0, 0, 0)},
		"second slot has a dst":        {ld, rawInsn(0, 1, 0, 0, 0)},
		"second slot has a src":        {ld, rawInsn(0, 0, 1, 0, 0)},
		"second slot has an offset":    {ld, rawInsn(0, 0, 0, 1, 0)},
		"first slot has an offset":     {rawInsn(ClassLD|ModeIMM|SizeDW, 1, 0, 2, 1), rawInsn(0, 0, 0, 0, 0)},
	} {
		if got, err := Decode(raw); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("%s: got (%v, %v), want EINVAL", name, got, err)
		}
	}
}

func TestDecodeDoesNotValidateTheRest(t *testing.T) {
	// Registers above R10, unknown opcodes, a ld_abs and a pseudo call are the
	// verifier's to reject.
	raw := []linux.EBPFInstruction{
		{Code: ClassALU64 | OpADD | SrcX, Registers: 0xfb},
		{Code: 0xff},
		rawInsn(ClassLD|ModeABS|SizeW, 0, 0, 0, 4),
		rawInsn(ClassJMP|OpCALL, 0, PseudoCall, 0, 3),
	}
	got, err := Decode(raw)
	if err != nil || len(got) != len(raw) {
		t.Fatalf("Decode: %d slots, %v", len(got), err)
	}
	if got[0].Dst != 0xb || got[0].Src != 0xf {
		t.Errorf("registers: dst %d src %d", got[0].Dst, got[0].Src)
	}
}

func TestDecodeEmpty(t *testing.T) {
	got, err := Decode(nil)
	if err != nil || len(got) != 0 {
		t.Errorf("Decode(nil) = %v, %v", got, err)
	}
}
