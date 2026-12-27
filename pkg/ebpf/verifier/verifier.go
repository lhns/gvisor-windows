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

// Package verifier is the eBPF verifier of ADR 0079: a Go port of the parts
// of kernel/bpf/verifier.c that the census programs need, giving Linux's
// accept/reject and errno for them and for the ported kernel selftests.
//
// Follows kernel/bpf/verifier.c and include/linux/bpf_verifier.h at Linux
// a79543c1 (bounds and tnum logic: kernel/bpf/tnum.c, ported in
// pkg/ebpf/tnum.go).
//
// Shape (milestone 2):
//   - check_cfg: reachability, back-edges allowed for privileged loads.
//   - do_check over bpf_verifier_state/bpf_reg_state (type, off, tnum
//     var_off, s64/u64/s32/u32 bounds, id, ref_obj_id), reg_bounds_sync,
//     adjust_scalar_min_max_vals, adjust_ptr_min_max_vals, stack slots
//     (spill/misc/zero/invalid, 512 bytes), check_mem_access per pointer
//     type, check_packet_access with find_good_pkt_pointers, OR_NULL
//     propagation, ringbuf reference tracking, check_helper_call against
//     helpers.Proto, LD_ABS/LD_IND, atomic add on map values, state pruning
//     (is_state_visited, liveness, precision marking), loop detection, the
//     1M processed-instruction and state limits.
//   - Context access through ctx.Table.ValidAccess; the result is recorded in
//     Insn.Aux (CtxField, CtxShift), map loads in Aux.MapIdx: no instruction
//     is rewritten.
//   - Privileged mode only: callers reject unprivileged loads with EPERM
//     before Verify (owner decision).
//
// Gates: the selftest list in testdata/selftests.txt, fixed before the
// verifier is written; the census loader parity case (61 accepted, the
// uprobe rejected with EACCES); the verifier-against-interpreter fuzz
// target.
package verifier

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
)

// Request is a PROG_LOAD as the verifier sees it, after the syscall layer
// has checked capabilities, the program type, flags, the license string and
// the instruction count.
type Request struct {
	Type           linux.BPFProgramType
	ExpectedAttach linux.BPFAttachType

	Insns []linux.EBPFInstruction

	// GPL is whether the license is GPL-compatible (gpl_only helpers).
	GPL bool

	// ProgFlags are the prog_flags Linux's verifier reads
	// (BPF_F_STRICT_ALIGNMENT, BPF_F_ANY_ALIGNMENT, BPF_F_TEST_STATE_FREQ...).
	ProgFlags uint32

	// MapByFD resolves a BPF_PSEUDO_MAP_FD/MAP_VALUE immediate (EBADF or
	// EINVAL as Linux for a bad fd). Verify calls it once per map-loading
	// LD_IMM64, reachable or not (as resolve_pseudo_ldimm64). The caller
	// takes a reference per successful call and owns them all: it keeps
	// them for the program's lifetime, or drops them if Verify fails. The
	// verifier never takes or drops references itself.
	MapByFD func(fd int32) (maps.Map, error)

	// NCPU is nr_cpu_ids: the number of possible CPUs of the sandbox. It
	// bounds the result of bpf_get_smp_processor_id (0 is taken as 1).
	NCPU int

	// LogLevel and LogSize as in bpf_attr; the log is returned in Result.
	// A log that does not fit LogSize is ENOSPC, as Linux.
	LogLevel uint32
	LogSize  uint32
}

// Result is a successful verification.
type Result struct {
	Code *ebpf.Code

	// Log is the verifier log (on success the "processed N insns ..."
	// summary at log level 1).
	Log []byte

	// Processed is the number of processed instructions (also the
	// verified_insns of bpf_prog_info).
	Processed uint32

	// Guarded are the headers of the loops that no trip count bounds: the
	// kernel gives them may_goto, which cancels the program when its time is
	// up. Nothing is rewritten here: the interpreter's budget of executed
	// instructions (ebpf.MaxRunInsns) stops such a loop, and the hook takes
	// the deny verdict of a defect.
	Guarded []int

	// RunBound is an upper bound of the instructions that a run executes,
	// from the processed instructions and the trip counts of the loops
	// (math.MaxUint64 if a loop has none). A run that exhausts
	// ebpf.MaxRunInsns with a lower bound is a termination bug.
	RunBound uint64
}
