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

//go:build amd64

package winstub

import (
	"errors"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"
)

// This file is the part of the patcher that depends only on the code bytes (no
// Windows API): decoding, finding syscall and %fs sites, choosing the window of
// instructions a patch replaces, and building the veneers of %fs sites (ADR 0020).
// It builds on every OS so that tools/windows/fsscan can report on Linux binaries.

// Instruction classes for displacing an instruction into a veneer.
const (
	clsOK       = iota // can be copied byte for byte
	clsLastOnly        // ret or indirect jmp: only as the last displaced instruction
	clsNever           // relative branch, call, int, ud2, other rip-relative, ...
	clsFS              // %fs memory access the veneer builder can rewrite
	clsFSBad           // %fs memory access in an encoding it cannot rewrite
	clsRip             // mov/lea of a rip-relative address into a register: relocatable
	clsBranch          // jmp or jcc rel8/rel32: only as the last displaced instruction, as an absolute jump
)

// Kinds of relocatable rip-relative instructions (ins.rkind).
const (
	ripLoad64 = iota + 1
	ripLoad32
	ripLea
)

type ins struct {
	off    int
	n      int
	op     x86asm.Op
	cls    uint8
	hasTgt bool
	tgt    int // branch target as an offset in the scanned range
	// clsRip: the address is off+n+ripDisp, the destination register rdst
	rkind   uint8
	rdst    uint8
	ripDisp int32
	// What a window may do with the instruction when it starts under the jump
	// (see effects; all false for instructions the decoder does not know).
	noFault bool   // it cannot fault: register operands only (or lea, nop)
	reexec  bool   // running it again gives the same result: writes registers only
	precise bool   // a fault or a stop at it leaves no part of it done
	rd, wr  uint16 // general registers it reads and writes (reexec)
}

// scanSite is what the patcher needs to know about one syscall or %fs
// instruction: the instructions around it (up to 3 before and after) and which
// are branch targets. It does not depend on the address the range is mapped at.
type scanSite struct {
	off int
	win [7]ins
	tgt [7]bool
	n   int
	s   int  // index of the site's instruction in win
	fs  bool // an %fs site (otherwise a syscall)
	// dead: the site follows an unconditional jmp or ret with no nop padding, stop
	// or direct branch target since: the offset right after that jump; -1 if not
	// (sweep.go). Data often sits there (ADR 0086 amendment, clause 4).
	dead int
}

type scanResult struct {
	pairs int // 0f 05 byte pairs
	sites []scanSite
	// tail0f: the last byte is 0x0f and starts an instruction (the sweep reaches
	// it): a `syscall` whose second byte is the first byte of the next range.
	tail0f bool
	// tailB: the offsets of the instructions that start in the last 64 bytes of the
	// range (nil if the range was not decoded): a point where the next range's
	// decoding can begin on a real instruction boundary.
	tailB []int
	// end15: where the last instruction that ends at least 15 bytes before the
	// end of the range ends (from if there is none): splitFSAt decodes from there.
	end15 int
	// pads: runs of nop padding of at least padMin bytes (%fs scans only), for
	// sites with no window (planFSNearPad).
	pads []padRun
}

// padRun is a run of nop instructions [off, off+n); inner: a branch targets a byte
// of it past its first.
type padRun struct {
	off, n int
	inner  bool
}

// padMin is the shortest run the padding forms use: a 2-byte jmp over a 2-byte hop
// (planFSRelay); planFSNearPad needs 2 bytes more than its jump.
const padMin = 4

// ---- decoding ------------------------------------------------------------------

var errTruncated = errors.New("truncated instruction")
