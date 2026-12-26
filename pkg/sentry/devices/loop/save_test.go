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


package loop

import (
	"bytes"
	"context"
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/state"
)

// TestSaveRestoreUnbound checks that a registry of unbound devices goes
// through the state package and is attached to its VFS again, and that a
// bound device refuses the checkpoint.
func TestSaveRestoreUnbound(t *testing.T) {
	reg := &registry{vfsObj: &vfs.VirtualFilesystem{}, devs: make(map[uint32]*Device)}
	for _, idx := range []int64{3, 7} {
		if _, err := reg.addLocked(idx); err != nil {
			t.Fatalf("addLocked(%d): %v", idx, err)
		}
	}
	reg.devs[7].SetReadAheadKB(256)
	if err := reg.prepareSave(); err != nil {
		t.Fatalf("prepareSave with unbound devices: %v", err)
	}

	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, reg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got := &registry{}
	if _, err := state.Load(context.Background(), &buf, got); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got.devs) != 2 || got.devs[3] == nil || got.devs[7] == nil {
		t.Fatalf("restored devices = %v, want loop3 and loop7", got.devs)
	}
	if ra := got.devs[7].Info().ReadAheadKB; ra != 256 {
		t.Errorf("restored read_ahead_kb = %d, want 256", ra)
	}
	if got.devs[7].Info().Bound || got.devs[7].diskseq.Load() != reg.devs[7].diskseq.Load() {
		t.Errorf("restored loop7: bound or wrong diskseq")
	}
	if registryFor(got.vfsObj) != got {
		t.Errorf("restored registry is not attached to its VFS")
	}

	reg.devs[3].bound = &binding{}
	if err := reg.prepareSave(); err == nil {
		t.Errorf("prepareSave with a bound device succeeded, want an error")
	}
}
