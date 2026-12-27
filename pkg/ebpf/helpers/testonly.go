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

package helpers

import (
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

// Test-only prototypes: the helpers the ported verifier selftests use as
// scalar sources or memory sinks. They are not in the production table and
// RegisterTestProtos panics outside a test binary (testing.Testing).
// Availability follows the kernel selectors (base: every type; skb_load_bytes
// the skb types; csum_diff tc and XDP).

type testEntry struct {
	p     *Proto
	avail func(t linux.BPFProgramType) bool
}

var (
	testMu     sync.RWMutex
	testActive int
	testProtos = map[int32]testEntry{}
)

func anyType(linux.BPFProgramType) bool { return true }

func skbTypes(t linux.BPFProgramType) bool {
	switch t {
	case linux.BPF_PROG_TYPE_SOCKET_FILTER, linux.BPF_PROG_TYPE_CGROUP_SKB,
		linux.BPF_PROG_TYPE_SCHED_CLS, linux.BPF_PROG_TYPE_SCHED_ACT:
		return true
	}
	return false
}

func tcXDP(t linux.BPFProgramType) bool {
	return t == linux.BPF_PROG_TYPE_SCHED_CLS || t == linux.BPF_PROG_TYPE_SCHED_ACT || t == linux.BPF_PROG_TYPE_XDP
}

func init() {
	for _, e := range []testEntry{
		{&Proto{ID: FuncTracePrintk, Name: "bpf_trace_printk_proto", Ret: RetInteger, GPLOnly: true,
			Args: args{ArgPtrToMemRdonly, ArgConstSize}}, anyType},
		{&Proto{ID: FuncGetPrandomU32, Name: "bpf_get_prandom_u32_proto", Ret: RetInteger}, anyType},
		{&Proto{ID: FuncSkbLoadBytes, Name: "bpf_skb_load_bytes_proto", Ret: RetInteger,
			Args: args{ArgPtrToCtx, ArgAnything, ArgPtrToUninitMem, ArgConstSize}}, skbTypes},
		{&Proto{ID: FuncCsumDiff, Name: "bpf_csum_diff_proto", Ret: RetInteger, PktAccess: true,
			Args: args{ArgPtrToMemRdonlyOrNull, ArgConstSizeOrZero, ArgPtrToMemRdonlyOrNull, ArgConstSizeOrZero, ArgAnything}}, tcXDP},
		{&Proto{ID: FuncProbeReadKernel, Name: "bpf_probe_read_kernel_proto", Ret: RetInteger, GPLOnly: true,
			Args: args{ArgPtrToUninitMem, ArgConstSizeOrZero, ArgAnything}}, anyType},
		{&Proto{ID: FuncRingbufOutput, Name: "bpf_ringbuf_output_proto", Ret: RetInteger,
			Args: args{ArgConstMapPtr, ArgPtrToMemRdonly, ArgConstSizeOrZero, ArgAnything}}, anyType},
		{&Proto{ID: FuncRingbufDiscard, Name: "bpf_ringbuf_discard_proto", Ret: RetVoid,
			Args: args{ArgPtrToRingbufMemRelease, ArgAnything}, Run: runRingbufDiscard}, anyType},
	} {
		testProtos[e.p.ID] = e
	}
}

// RegisterTestProtos makes the test-only prototypes visible to Lookup until
// tb's test ends. It panics when called from a non-test binary.
func RegisterTestProtos(tb testing.TB) {
	if !testing.Testing() {
		panic("helpers.RegisterTestProtos called outside a test binary")
	}
	testMu.Lock()
	testActive++
	testMu.Unlock()
	tb.Cleanup(func() {
		testMu.Lock()
		testActive--
		testMu.Unlock()
	})
}

func testProto(id int32, t linux.BPFProgramType, _ linux.BPFAttachType) *Proto {
	testMu.RLock()
	defer testMu.RUnlock()
	if testActive == 0 {
		return nil
	}
	if e, ok := testProtos[id]; ok && e.avail(t) {
		return e.p
	}
	return nil
}
