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

package ctx

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
)

// KPROBE and TRACEPOINT contexts are raw-offset byte ranges that programs
// of these types may read (and for pt_regs write) but that never run
// (ADR 0079 "Not attached"): a valid access returns a nil field. Follows
// kernel/trace/bpf_trace.c kprobe_prog_is_valid_access and
// tp_prog_is_valid_access at Linux v7.0.

// Sizes of the guest's struct pt_regs, the kernel-internal one that
// kprobe_prog_is_valid_access bounds by (arch/x86/include/uapi/asm/ptrace.h:
// 21 words; arch/arm64/include/asm/ptrace.h: user_pt_regs 272 + orig_x0,
// syscallno/pmr, sdei_ttbr1, stackframe 24, pcpu_gprs and padding = 336).
const (
	ptRegsAMD64 = 168
	ptRegsARM64 = 336

	// PerfMaxTraceSize is PERF_MAX_TRACE_SIZE (include/linux/trace_events.h).
	PerfMaxTraceSize = 8192
)

var (
	kprobeAMD64 = Table{Type: linux.BPF_PROG_TYPE_KPROBE, Size: ptRegsAMD64, ValidAccess: kprobeAccess(ptRegsAMD64)}
	kprobeARM64 = Table{Type: linux.BPF_PROG_TYPE_KPROBE, Size: ptRegsARM64, ValidAccess: kprobeAccess(ptRegsARM64)}
)

// KprobeTable returns the KPROBE table for a GOARCH value ("arm64", else
// amd64).
func KprobeTable(goarch string) *Table {
	if goarch == "arm64" {
		return &kprobeARM64
	}
	return &kprobeAMD64
}

// kprobeAccess: any aligned access inside pt_regs, reads and writes (v7.0
// only records kprobe_write_ctx on a write).
func kprobeAccess(size0 uint32) func(int32, uint32, bool, linux.BPFAttachType) (*Field, uint8, string, bool) {
	return func(off int32, size uint32, _ bool, _ linux.BPFAttachType) (*Field, uint8, string, bool) {
		ok := off >= 0 && uint32(off) < size0 && size != 0 && uint32(off)%size == 0 && uint32(off)+size <= size0
		return result(off, size, nil, 0, ok)
	}
}

var tracepointTable = Table{
	Type: linux.BPF_PROG_TYPE_TRACEPOINT, Size: PerfMaxTraceSize,
	ValidAccess: func(off int32, size uint32, write bool, _ linux.BPFAttachType) (*Field, uint8, string, bool) {
		// The first 8 bytes (the common trace entry pointer) are off limits.
		ok := off >= 8 && off < PerfMaxTraceSize && !write && size != 0 && uint32(off)%size == 0
		return result(off, size, nil, 0, ok)
	},
}
