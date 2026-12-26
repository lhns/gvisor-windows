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

package binderfs

import "testing"

func TestMinorAllocator(t *testing.T) {
	var ft FilesystemType
	ft.mu.Lock()
	defer ft.mu.Unlock()
	for want := uint32(0); want < 130; want++ {
		got, err := ft.allocMinorLocked(maxMinor)
		if err != nil || got != want {
			t.Fatalf("alloc = %d, %v; want %d", got, err, want)
		}
	}
	ft.freeMinorLocked(5)
	ft.freeMinorLocked(70)
	for _, want := range []uint32{5, 70, 130} {
		if got, err := ft.allocMinorLocked(maxMinor); err != nil || got != want {
			t.Fatalf("alloc = %d, %v; want %d", got, err, want)
		}
	}
	// The limit is exclusive and checked on the lowest free minor.
	if _, err := ft.allocMinorLocked(131); err == nil {
		t.Errorf("alloc below a full range succeeded")
	}
	if got, err := ft.allocMinorLocked(132); err != nil || got != 131 {
		t.Errorf("alloc = %d, %v; want 131", got, err)
	}
}

func TestValidName(t *testing.T) {
	for name, want := range map[string]bool{
		"binder": true, ".hidden": true, "a b": true,
		"": false, ".": false, "..": false, "a/b": false, "/": false,
	} {
		if got := validName(name); got != want {
			t.Errorf("validName(%q) = %v, want %v", name, got, want)
		}
	}
}
