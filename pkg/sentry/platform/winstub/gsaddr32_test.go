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
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// Address-size prefix (0x67) on %fs/%gs accesses: the address is the 32-bit sum, then
// the segment base. parseFS must never take a prefix byte for the opcode.

// artCheck is `mov %gs:(%eax),%r14`, ART's Thread::InitCpu self check.
var artCheck = []byte{0x65, 0x67, 0x4c, 0x8b, 0x30}

func TestParseFSAddr32(t *testing.T) {
	r, ok := parseFS(artCheck)
	if !ok || !r.gs || !r.addr32 || r.base != 0 || r.index != -1 || r.disp != 0 || r.regx != 14 {
		t.Errorf("art check: ok=%v %+v", ok, r)
	}
	r, ok = parseFS([]byte{0x64, 0x67, 0x4c, 0x8b, 0x74, 0x90, 0x08}) // mov %fs:8(%eax,%edx,4),%r14
	if !ok || r.gs || !r.addr32 || r.base != 0 || r.index != 2 || r.scale != 2 || r.disp != 8 {
		t.Errorf("indexed: ok=%v %+v", ok, r)
	}
	for _, b := range [][]byte{
		{0x65, 0x2e, 0x48, 0x8b, 0x08},             // %cs override too
		{0x65, 0x3e, 0x48, 0x8b, 0x08},             // %ds
		{0x65, 0x26, 0x48, 0x8b, 0x08},             // %es
		{0x65, 0x36, 0x48, 0x8b, 0x08},             // %ss
		{0x64, 0x64, 0x48, 0x8b, 0x08},             // a second %fs
		{0x65, 0x65, 0x48, 0x8b, 0x08},             // a second %gs
		{0x65, 0x48, 0x67, 0x8b, 0x08},             // a prefix after REX is not an opcode
		{0x65, 0x48, 0x2e, 0x8b, 0x08},             // nor is a segment prefix
		{0x65, 0x67, 0x8b, 0x05, 0, 0, 0, 0},       // eip-relative
		{0x65, 0x67, 0xa1, 1, 0, 0, 0, 0, 0, 0, 0}, // moffs
		{0x65, 0x67, 0xc5, 0xf8, 0x10, 0x00},       // VEX with a 32-bit address
		{0x65, 0x67},                               // truncated
	} {
		if r, ok := parseFS(b); ok {
			t.Errorf("% x parsed: %+v", b, r)
		}
	}
}

func TestFSVeneerAddr32(t *testing.T) {
	list := decodeRange(artCheck, 0, len(artCheck), nil, nil)
	if len(list) != 1 || list[0].cls != clsFS {
		t.Fatalf("% x: %+v, want one clsFS", artCheck, list)
	}
	v, ok := buildFSVeneer(artCheck, 0x400000, list, 0, 0, 0)
	if !ok {
		t.Fatal("no veneer")
	}
	if v.r1 != 3 || v.r2 != 6 || !v.two {
		t.Fatalf("registers r1=%d r2=%d two=%v, want rbx and rsi", v.r1, v.r2, v.two)
	}
	var want []byte
	want = append(want, gsMov(false, 3, stubasm.TebSave)...)
	want = append(want, gsMov(false, 6, stubasm.TebSave2)...)
	if v.saved != uint32(len(want)) {
		t.Errorf("saved %d, want %d", v.saved, len(want))
	}
	want = append(want, gsMov(true, 6, stubasm.TebGS)...)
	want = append(want, 0x67, 0x40, 0x8d, 0x9c, 0x20, 0, 0, 0, 0) // lea (%eax),%ebx
	want = append(want, 0x48, 0x8d, 0x5c, 0x33, 0)                // lea (%rbx,%rsi),%rbx
	want = append(want, 0x4c, 0x8b, 0xb4, 0x23, 0, 0, 0, 0)       // mov (%rbx),%r14
	if v.restore != uint32(len(want)) {
		t.Errorf("restore %d, want %d", v.restore, len(want))
	}
	want = append(want, gsMov(true, 6, stubasm.TebSave2)...)
	want = append(want, gsMov(true, 3, stubasm.TebSave)...)
	if v.rlen != uint32(len(gsMov(true, 6, stubasm.TebSave2))+len(gsMov(true, 3, stubasm.TebSave))) {
		t.Errorf("rlen %d", v.rlen)
	}
	if !bytes.HasPrefix(v.code, want) {
		t.Errorf("veneer % x\nwant prefix % x", v.code, want)
	}
	// The %fs twin loads the base from TebFS.
	fsb := append([]byte{0x64}, artCheck[1:]...)
	l2 := decodeRange(fsb, 0, len(fsb), nil, nil)
	v2, ok := buildFSVeneer(fsb, 0x400000, l2, 0, 0, 0)
	if !ok || !bytes.Contains(v2.code, gsMov(true, int(v2.r2), stubasm.TebFS)) || bytes.Contains(v2.code, gsMov(true, int(v2.r2), stubasm.TebGS)) {
		t.Errorf("%%fs twin: ok=%v % x", ok, v2.code)
	}
}
