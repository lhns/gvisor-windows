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
	"bytes"
	"debug/elf"
	"testing"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/loader/vdsodata"
	"gvisor.dev/gvisor/pkg/sentry/mm/elfdata"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// TestVDSOTextBytes maps the Sentry's vDSO as the Sentry does (loader.vdsoTextData:
// MapFileText with the data ranges elfdata finds in it) and checks that no byte
// outside .text changes, while its getcpu is still patched. "__vdso_time\0" in
// .dynstr ends in 65 00 5f 5f, `add %bl,%gs:0x5f(%rdi)` to a linear decode; mapped
// without the ranges (MapFile, the vDSO's route before) that look-alike is
// rewritten (ADR 0086) and the guest no longer finds the symbol: the control.
func TestVDSOTextBytes(t *testing.T) {
	bin := vdsodata.Binary
	f, err := elf.NewFile(bytes.NewReader(bin))
	if err != nil {
		t.Fatal(err)
	}
	text := f.Section(".text")
	if text == nil {
		t.Fatal("the vDSO has no .text")
	}
	data, unsure, lazy := elfdata.Analyze(bytes.NewReader(bin), int64(len(bin)))
	if lazy || len(data) == 0 {
		t.Fatalf("elfdata: data %v lazy %v, want data ranges", data, lazy)
	}
	abs := func(rs []elfdata.Range) []hostarch.AddrRange {
		var out []hostarch.AddrRange
		for _, r := range rs {
			out = append(out, hostarch.AddrRange{Start: hostarch.Addr(textBase + r.Start), End: hostarch.Addr(textBase + r.End)})
		}
		return out
	}
	n := (len(bin) + pageSz - 1) / pageSz
	h := newHarness(t)
	fr := h.pages(bin, n)
	read := func(m *testMM) []byte {
		t.Helper()
		b, ok := m.as.(*addressSpace).readStub(textBase, len(bin))
		if !ok {
			t.Fatal("cannot read the vDSO back")
		}
		return b
	}
	// The executable segment's bytes that differ from the vDSO's, outside .text. (The
	// file goes on past the segment, with sections that are not loaded.)
	var seg uint64
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 {
			if p.Off != 0 {
				t.Fatalf("the vDSO's executable segment starts at %#x, want 0", p.Off)
			}
			seg = p.Filesz
		}
	}
	outside := func(b []byte) []int {
		var d []int
		for i := range b[:seg] {
			if (uint64(i) < text.Offset || uint64(i) >= text.Offset+text.Size) && b[i] != bin[i] {
				d = append(d, i)
			}
		}
		return d
	}

	m := h.newMM()
	if err := mapText(m.as.(*addressSpace), textBase, h.mf, fr, rx, false, abs(data), abs(unsure), nil, platform.TextSource{}); err != nil {
		t.Fatalf("MapFileText: %v", err)
	}
	b := read(m)
	if d := outside(b); len(d) > 0 {
		t.Errorf("with its data ranges, %d bytes of the vDSO's executable segment outside .text changed, first at %#x: % x, want % x", len(d), d[0], b[d[0]:min(d[0]+8, len(b))], bin[d[0]:min(d[0]+8, len(bin))])
	}
	if bytes.Equal(b[text.Offset:text.Offset+text.Size], bin[text.Offset:text.Offset+text.Size]) {
		t.Error("the vDSO's .text came out unpatched: its getcpu syscall should be")
	}

	c := h.newMM()
	h.mapAt(c, textBase, fr, rx)
	if d := outside(read(c)); len(d) == 0 {
		t.Error("control: mapped without data ranges, no byte outside .text changed: the scan no longer finds the gs look-alike in .dynstr, and the test checks nothing")
	}
}
