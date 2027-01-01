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

//go:build windows && amd64

package winstub

import (
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// TestPieceRelMemo: a long list is made once per piece of a file and shared by every
// mapping of it, wherever it is mapped; the second mapping is given no ranges (mm
// skips the conversion) and gets the same lists and key; a short list is not memoized.
func TestPieceRelMemo(t *testing.T) {
	td := &memmap.TextData{}
	var at1, at2 []hostarch.AddrRange
	for i := uint64(0); i < 100; i++ {
		at1 = append(at1, hostarch.AddrRange{Start: hostarch.Addr(0x10000 + 32*i), End: hostarch.Addr(0x10000 + 32*i + 8)})
		at2 = append(at2, hostarch.AddrRange{Start: hostarch.Addr(0x70000 + 32*i), End: hostarch.Addr(0x70000 + 32*i + 8)})
	}
	src := platform.TextSource{TD: td, TDOff: 0x4000}
	a, ka := pieceRel(0x10000, 0x11000, at1, nil, nil, src)
	b, kb := pieceRel(0x70000, 0x71000, nil, nil, nil, src) // (another address space, mm gave no ranges)
	if len(a.data) != 100 || a.data[1] != (rng{32, 40}) {
		t.Fatalf("data %v", a.data[:2])
	}
	if !slices.Equal(a.data, b.data) || &a.data[0] != &b.data[0] || ka != kb || ka == "" {
		t.Errorf("second mapping does not share the first's lists and key")
	}
	if cap(a.data) != len(a.data) {
		t.Errorf("spare capacity %d > %d", cap(a.data), len(a.data))
	}
	c, kc := pieceRel(0x70000, 0x71000, at2, nil, nil, src)
	if &c.data[0] != &a.data[0] || kc != ka {
		t.Errorf("same piece at another address: not shared")
	}
	if _, kd := pieceRel(0x70000, 0x71000, at2, nil, []hostarch.Addr{0x72000}, src); kd == ka {
		t.Errorf("a TLS slot is not in the key")
	}
	short := platform.TextSource{TD: td, TDOff: 0x9000}
	if _, ok := td.MemoGet(0x9000, 0x1000); ok {
		t.Fatal("memo before")
	}
	pieceRel(0x10000, 0x11000, at1[:3], nil, nil, short)
	if _, ok := td.MemoGet(0x9000, 0x1000); ok {
		t.Errorf("a short list was memoized")
	}
}
