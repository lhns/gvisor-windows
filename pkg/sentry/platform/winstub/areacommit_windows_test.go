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

package winstub

import (
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// newAreaForTest returns an address space with only a stub-area view: a reserved
// section of the area's size, as addressSpace.start makes it.
func newAreaForTest(t *testing.T) *addressSpace {
	t.Helper()
	size := stubasm.AreaHi - stubasm.AreaLo
	s, err := call(pCreateMapping, ^uintptr(0), 0, uintptr(pageExecRW)|secReserveAttr, uintptr(size>>32), uintptr(size&0xFFFFFFFF), 0)
	if err != nil {
		t.Fatalf("CreateFileMapping: %v", err)
	}
	b, err := call(pMapViewOfFile, s, fileMapAllExec, 0, 0, 0)
	if err != nil {
		t.Fatalf("MapViewOfFile: %v", err)
	}
	t.Cleanup(func() { pUnmapViewOfFile.Call(b); pCloseHandle.Call(s) })
	return &addressSpace{areaSec: s, areaView: ptr(b)}
}

// A write commits exactly the units it touches; the rest stays reserved.
func TestAreaCommitOnWrite(t *testing.T) {
	if areaCommitAll {
		t.Skip("WINSTUB_AREA_COMMIT_ALL is set")
	}
	as := newAreaForTest(t)
	addr := stubasm.AreaLo + 3*areaPageSize - 4 // straddles two units
	as.areaWrite(addr, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	if got := as.fsGet(addr, 8); got[0] != 1 || got[7] != 8 {
		t.Fatalf("read back %v", got)
	}
	n := 0
	for _, w := range as.areaPages {
		for ; w != 0; w &= w - 1 {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d units committed, want 2", n)
	}
	if as.dead.Load() {
		t.Errorf("address space dead after a good commit")
	}
}

// Out of host commit: the write is dropped, the address space is dead (its
// process gets SIGKILL at its next switch), and the Sentry does not panic.
func TestAreaCommitFailureKillsOnlyTheAddressSpace(t *testing.T) {
	if areaCommitAll {
		t.Skip("WINSTUB_AREA_COMMIT_ALL is set")
	}
	areaCommitFail = func() bool { return true }
	defer func() { areaCommitFail = nil }()
	as := newAreaForTest(t)
	as.areaWrite(stubasm.TrapCode, []byte{0xcc}) // must not fault or panic
	if !as.dead.Load() {
		t.Fatalf("address space alive after a failed commit")
	}
	if b := as.fsRaw(stubasm.TrapCode, 8); b != nil {
		t.Errorf("fsRaw returned memory of an uncommitted page")
	}
	if got := as.fsGet(stubasm.TrapCode, 4); len(got) != 4 || got[0] != 0 {
		t.Errorf("fsGet = %v, want 4 zero bytes", got)
	}
}
