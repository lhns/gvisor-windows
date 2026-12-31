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
	"testing"
)

// TestGSKnownCode: patchCode leaves %gs look-alikes outside known code as they are
// (ADR 0086 amendment): claude's two shapes after an unconditional jump, invalid
// encodings; and keeps for patching a register form that an entry (FDE or symbol
// start) reaches, and an absolute form after a jump.
func TestGSKnownCode(t *testing.T) {
	// claude's jump table: lea 0(%rip),%rsi; xor %eax,%eax; jmp *(%rsi,%rax,8); 65 00 00 00; add %r13,%r8; ret
	claude1 := []byte{0x48, 0x8d, 0x35, 0, 0, 0, 0, 0x31, 0xc0, 0xff, 0x24, 0xc6, 0x65, 0x00, 0x00, 0x00, 0x4d, 0x01, 0xe8, 0xc3}
	// claude's jmp rel8: jmp +4; 65 01 00 00; movzwl %r10w,%r10d; ret
	claude2 := []byte{0xeb, 0x04, 0x65, 0x01, 0x00, 0x00, 0x45, 0x0f, 0xb7, 0xd2, 0xc3}
	// "e.cc", "en": two segment overrides, a string op
	invalid := []byte{0xc3, 0x65, 0x2e, 0x63, 0x63, 0x00, 0x65, 0x6e, 0x00, 0xc3}
	for _, tc := range []struct {
		name    string
		code    []byte
		site    int
		entries []int
		left    int // gsLeft kind, -1: kept for patching
	}{
		{"claude jump table", claude1, 12, nil, gsLeftDead},
		{"claude jmp rel8", claude2, 2, nil, gsLeftDead},
		{"two segment overrides", invalid, 1, nil, gsLeftInvalid},
		{"jump table, an entry at the site", claude1, 12, []int{12}, -1},
		{"absolute form after ret", []byte{0xc3, 0x65, 0x48, 0x8b, 0x04, 0x25, 0xd8, 0, 0, 0, 0xc3}, 1, nil, -1},
		{"register form, no jump before", []byte{0x48, 0x89, 0xc3, 0x65, 0x48, 0x8b, 0x08, 0xc3}, 3, nil, -1},
	} {
		code := bytes.Clone(tc.code)
		scan := scanTextWant(code, 0, fsAll, nil)
		as := &addressSpace{p: &Platform{fsRewrite: true, fsVeneers: true}}
		cl := claims{zhi: len(code)}
		own := false
		var st siteStats
		as.gsKnownCode(code, 0x7ffff000, 0, len(code), scan, &cl, &own, &st, unsureCtx{entries: tc.entries, fdes: true})
		if !bytes.Equal(code, tc.code) {
			t.Errorf("%s: the pass changed bytes", tc.name)
		}
		left := cl.inFixed(tc.site)
		if left != (tc.left >= 0) {
			t.Errorf("%s: site %d left %v, want %v", tc.name, tc.site, left, tc.left >= 0)
		}
		if tc.left >= 0 && as.gsLeft[tc.left].Load() == 0 {
			t.Errorf("%s: not counted as %q", tc.name, gsLeftName[tc.left])
		}
	}
	// Through patchCode: claude's bytes stay as they are.
	for _, c := range [][]byte{claude1, claude2} {
		code := bytes.Clone(c)
		as := &addressSpace{p: &Platform{fsRewrite: true, fsVeneers: true}}
		as.patchCode(code, 0x7ffff000, 0, 0, 0, len(code), nil, unsureCtx{fdes: true})
		if !bytes.Equal(code, c) {
			t.Errorf("% x became % x", c, code)
		}
	}
}
