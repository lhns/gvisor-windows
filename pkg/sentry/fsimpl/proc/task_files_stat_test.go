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

package proc

import "testing"

// TestStatMMFieldsExited: /proc/[pid]/stat of a task whose mm is gone (it exited
// while the file was read) reads zeros instead of dereferencing a nil mm, for
// any reader (cleanstorm 52557790939: runsc down in mm.ArgvStart).
func TestStatMMFieldsExited(t *testing.T) {
	for _, canTrace := range []bool{false, true} {
		if f := statMMFields(nil, canTrace); f != (statFields{}) {
			t.Errorf("statMMFields(nil, %v) = %+v, want zeros", canTrace, f)
		}
	}
}
