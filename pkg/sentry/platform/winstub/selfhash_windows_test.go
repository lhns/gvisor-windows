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

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// TestPatchedModuleHMAC: the HMAC of a BoringCrypto module (ADR 0084) is computed
// over the text as the process runs it. A module with a syscall site (patched in
// every mode) hashes differently from the file's bytes and is reported patched; a
// module without one is not; a second address space gets the same sum from the memo.
func TestPatchedModuleHMAC(t *testing.T) {
	page := bytes.Repeat([]byte{0x90}, pageSz)
	copy(page[0x180:], []byte{0xb8, 0x27, 0, 0, 0, 0x0f, 0x05}) // mov $39,%eax; syscall
	copy(page[0x200:], []byte{0xc3})
	rodata := bytes.Repeat([]byte{0x5a}, 64)
	patchedAR := hostarch.AddrRange{Start: textBase + 0x100, End: textBase + 0x200}
	cleanAR := hostarch.AddrRange{Start: textBase + 0x400, End: textBase + 0x500}

	h := newHarness(t)
	fr := h.pages(page, 1)
	mapIn := func() *addressSpace {
		t.Helper()
		as := h.newMM().as.(*addressSpace)
		if err := mapText(as, textBase, h.mf, fr, rx, false, nil, nil, nil, platform.TextSource{}); err != nil {
			t.Fatalf("mapping: %v", err)
		}
		return as
	}
	origOf := func(ar hostarch.AddrRange) [32]byte {
		return moduleHMAC(page[ar.Start-textBase:ar.End-textBase], rodata)
	}

	for i := 0; i < 2; i++ { // the second address space hits the memo (and the text cache)
		as := mapIn()
		got, ok := as.readStub(uint64(patchedAR.Start), int(patchedAR.Length()))
		if !ok {
			t.Fatalf("space %d: cannot read the text", i)
		}
		if bytes.Equal(got, page[0x100:0x200]) {
			t.Fatalf("space %d: the syscall site was not patched", i)
		}
		sum, patched, err := as.PatchedModuleHMAC(patchedAR, rodata, origOf(patchedAR))
		if err != nil || !patched {
			t.Fatalf("space %d: PatchedModuleHMAC = %v, %v; want patched", i, patched, err)
		}
		if want := moduleHMAC(got, rodata); sum != want {
			t.Fatalf("space %d: sum %x, want the HMAC of the text as run %x", i, sum, want)
		}
		if sum == origOf(patchedAR) {
			t.Fatalf("space %d: the sum is the file's", i)
		}
		if _, ok := moduleMemoGet(got, rodata); !ok {
			t.Fatalf("space %d: the sum is not in the memo", i)
		}

		sum, patched, err = as.PatchedModuleHMAC(cleanAR, rodata, origOf(cleanAR))
		if err != nil || patched || sum != origOf(cleanAR) {
			t.Fatalf("space %d: unpatched module: %x, %v, %v; want the file's sum, not patched", i, sum, patched, err)
		}
	}

	if _, _, err := mapIn().PatchedModuleHMAC(hostarch.AddrRange{Start: 0x10000000, End: 0x10001000}, rodata, [32]byte{}); err == nil {
		t.Fatalf("an unmapped range was hashed")
	}
}
