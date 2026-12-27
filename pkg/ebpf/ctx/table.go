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
	"fmt"
	"runtime"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

// Lookup returns the context table of program type t, or nil for a type the
// verifier does not handle. KPROBE gets the pt_regs of the guest architecture
// (the host's, as the Sentry runs the guest natively).
func Lookup(t linux.BPFProgramType) *Table {
	switch t {
	case linux.BPF_PROG_TYPE_SOCKET_FILTER:
		return &socketFilterTable
	case linux.BPF_PROG_TYPE_SCHED_CLS:
		return &schedClsTable
	case linux.BPF_PROG_TYPE_SCHED_ACT:
		return &schedActTable
	case linux.BPF_PROG_TYPE_CGROUP_SKB:
		return &cgroupSkbTable
	case linux.BPF_PROG_TYPE_XDP:
		return &xdpTable
	case linux.BPF_PROG_TYPE_CGROUP_SOCK:
		return &cgroupSockTable
	case linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR:
		return &cgroupSockAddrTable
	case linux.BPF_PROG_TYPE_CGROUP_SOCKOPT:
		return &cgroupSockoptTable
	case linux.BPF_PROG_TYPE_KPROBE:
		return KprobeTable(runtime.GOARCH)
	case linux.BPF_PROG_TYPE_TRACEPOINT:
		return &tracepointTable
	}
	return nil
}

// invalid is the log line of __check_ctx_access.
func invalid(off int32, size uint32) string {
	return fmt.Sprintf("invalid bpf_context access off=%d size=%d", off, size)
}

// in reports whether off is in [lo, hi): the bpf_ctx_range macros.
func in(off int32, lo, hi uint32) bool {
	return off >= 0 && uint32(off) >= lo && uint32(off) < hi
}

// narrowOK is bpf_ctx_narrow_access_ok.
func narrowOK(size, sizeDefault uint32) bool {
	return size != 0 && size <= sizeDefault && size&(size-1) == 0
}

// fieldAt returns the plain (not Wide) field that contains byte off.
func fieldAt(fs []Field, off uint32) *Field {
	for i := range fs {
		f := &fs[i]
		if !f.Wide && off >= f.Off && off < f.Off+f.Size {
			return f
		}
	}
	return nil
}

// wideAt returns the Wide field that starts at off.
func wideAt(fs []Field, off uint32) *Field {
	for i := range fs {
		if f := &fs[i]; f.Wide && f.Off == off {
			return f
		}
	}
	return nil
}

// result builds ValidAccess's return value from an inner predicate that
// yields the field and shift.
func result(off int32, size uint32, f *Field, shift uint8, ok bool) (*Field, uint8, string, bool) {
	if !ok {
		return nil, 0, invalid(off, size), false
	}
	return f, shift, "", true
}
