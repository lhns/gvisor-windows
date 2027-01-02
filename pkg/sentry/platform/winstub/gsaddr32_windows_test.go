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

//go:build amd64 && windows

package winstub

import "testing"

// A thread stopped inside the veneer of an addr32 form is reported at the instruction
// and gets both scratch registers back.
func TestUnwindAddr32(t *testing.T) {
	list := decodeRange(artCheck, 0, len(artCheck), nil, nil)
	v, ok := buildFSVeneer(artCheck, 0x400000, list, 0, 0, 0)
	if !ok {
		t.Fatal("no veneer")
	}
	info := &fsVenInfo{lo: 0x1000, w0: 0x400000, v: v}
	cases := []struct {
		off     uint32
		newRip  uint64
		restore bool
	}{
		{v.saved, 0, true},       // before the lea: back to the instruction
		{v.restore - 1, 0, true}, // inside the instruction's own bytes
		{v.restore, 5, true},     // the instruction has completed
		{v.restore + 9, 5, true}, // between the two restores
	}
	for _, c := range cases {
		rip, r1, restore, _ := info.unwind(info.lo + uint64(c.off))
		if rip != info.w0+c.newRip || !restore || r1 != int(v.r1) {
			t.Errorf("off %d: rip %#x r1 %d restore %v, want rip %#x r1 %d restore true", c.off, rip, r1, restore, info.w0+c.newRip, v.r1)
		}
	}
}
