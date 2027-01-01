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

// TestGSLeftInLazyAnonText: lazy anonymous text may hold data (the vDSO's dynsym and
// dynstr, whose 0x65 bytes decode as %gs instructions), so its %gs sites are left as
// they are, like its %fs ones (ADR 0053), and counted as their own kind.
func TestGSLeftInLazyAnonText(t *testing.T) {
	code := make([]byte, pageSz)
	pos := copy(code, []byte{0x65, 0x48, 0x8b, 0x04, 0x25, 0x10, 0, 0, 0, 0xc3}) // mov %gs:0x10,%rax; ret
	for _, s := range []string{"__vdso_time", "clock_gettime", "__vdso_getcpu", "time", "getcpu", "gettimeofday"} {
		pos += copy(code[pos:], s+"\x00")
	}
	orig := bytes.Clone(code)
	want := 0
	for _, s := range scanTextWant(code, 0, 0, fsAll, nil).sites {
		if s.fs && hasGSPrefix(code[s.off:s.off+s.win[s.s].n]) {
			want++
		}
	}
	if want == 0 {
		t.Fatal("the page holds no gs site")
	}
	as := &addressSpace{p: &Platform{fsRewrite: true, fsVeneers: true}}
	as.patchCode(code, 0x7ffff000, 0, 0, 0, len(code), nil, unsureCtx{anon: true})
	if !bytes.Equal(code, orig) {
		t.Error("a byte of lazy anonymous text changed")
	}
	if got := int(as.gsLeft[gsLeftAnon].Load()); got != want {
		t.Errorf("left %%gs sites in anonymous text: %d, want %d", got, want)
	}
}
