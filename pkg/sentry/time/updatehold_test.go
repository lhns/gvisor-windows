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

package time

import (
	"testing"
	"time"
)

// Until UpdateHold's unlock, nothing reads the clocks: GetTime waits, so the
// Sentry never uses parameters the vDSO does not have yet.
func TestUpdateHoldBlocksReaders(t *testing.T) {
	c := NewCalibratedClocks(false)
	for i := 0; i < 3; i++ {
		c.Update(false)
	}
	_, unlock := c.UpdateHold(false)
	done := make(chan struct{})
	go func() {
		c.GetTime(Monotonic)
		close(done)
	}()
	select {
	case <-done:
		unlock()
		t.Fatalf("GetTime returned while the clocks were held")
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("GetTime still blocked after unlock")
	}
}
