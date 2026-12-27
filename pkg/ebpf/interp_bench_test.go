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

	"gvisor.dev/gvisor/pkg/ebpf/ctx"
)

// BenchmarkFilter is a 10-instruction packet filter.
func BenchmarkFilter(b *testing.B) {
	cx := newFakeCtx(64)
	c := prog(
		ctxld(SizeW, 2, 1, 0, fData, ctx.Packet, 0),
		ctxld(SizeW, 3, 1, 4, fDataEnd, ctx.PacketEnd, 0),
		mov64r(4, 2), alu64i(OpADD, 4, 14),
		jmpr(OpJGT, 4, 3, 3),
		ldx(SizeB, 5, 2, 9),
		mov64i(0, 1),
		jmpi(OpJEQ, 5, 6, 1),
		mov64i(0, 0),
		exit())
	cpus := NewCPUSlots(4)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Run(c, cx, cpus); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkMapUpdate is a ~500-instruction program that looks up a map value
// and updates it, as the traffic accounting programs do.
func BenchmarkMapUpdate(b *testing.B) {
	m := newFakeMap(16, 0)
	var tail []any
	for i := 0; i < 120; i++ {
		tail = append(tail, alu64i(OpADD, 7, int32(i)), alu64i(OpAND, 7, 0xffff), alu64r(OpXOR, 7, 6), mov64r(6, 7))
	}
	tail = append(tail, jmpi(OpJEQ, 0, 0, 5), mov64r(2, 7), alu64i(OpADD, 2, 1), mov64i(1, 1), xadd(SizeDW, 0, 1, 0), mov64i(0, 0), exit())
	c := lookupHead(m, 0, tail...)
	// r7 = the packet length, loaded before r1 is reused.
	c.Insns = append([]Insn{ctxld(SizeW, 7, 1, 0, fLen, ctx.Scalar, 0)}, c.Insns...)
	cx := newFakeCtx(0)
	cx.fields[fLen] = 1500
	cpus := NewCPUSlots(4)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Run(c, cx, cpus); err != nil {
			b.Fatal(err)
		}
	}
}
