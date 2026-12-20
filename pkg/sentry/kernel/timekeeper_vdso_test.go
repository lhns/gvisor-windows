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

package kernel

import (
	"testing"

	sentrytime "gvisor.dev/gvisor/pkg/sentry/time"
)

// windowWriter stands for VDSOParamPage: open is true between the write's two
// sequence increments, the window in which the vDSO's readers spin.
type windowWriter struct{ open bool }

func (w *windowWriter) Write(f func() vdsoParams) error {
	w.open = true
	f()
	w.open = false
	return nil
}

// The calibrated clocks are sampled and updated before the write window opens:
// the window holds only the copy of the parameters, never the host clock reads
// and lock waits of the update (gvisor-windows node
// platform-stub-spin-under-exec-load: guest readers spun for as long as an update
// inside the window took, and starved the Sentry).
func TestUpdateVDSOSamplesOutsideTheWindow(t *testing.T) {
	clocks := sentrytime.NewCalibratedClocks(false)
	if _, ok := sentrytime.Clocks(clocks).(holdingUpdater); !ok {
		t.Fatalf("CalibratedClocks has no UpdateHold: its update runs inside the vDSO write window")
	}
	w := &windowWriter{}
	inWindow := false
	for i := 0; i < 3; i++ { // (the first updates only collect samples)
		if err := updateVDSO(w, clocks, false, func(res sentrytime.UpdateResult) vdsoParams {
			inWindow = w.open
			return vdsoParams{}
		}); err != nil {
			t.Fatalf("updateVDSO: %v", err)
		}
		if !inWindow {
			t.Fatalf("the parameters were not computed inside the write")
		}
	}
}

// countingClocks is a Clocks without UpdateHold: it is updated inside the
// window, as before.
type countingClocks struct {
	sentrytime.Clocks
	w        *windowWriter
	inWindow bool
}

func (c *countingClocks) Update(parked bool) sentrytime.UpdateResult {
	c.inWindow = c.w.open
	return sentrytime.UpdateResult{}
}

func TestUpdateVDSOOtherClocksInsideTheWindow(t *testing.T) {
	w := &windowWriter{}
	c := &countingClocks{w: w}
	if err := updateVDSO(w, c, false, func(sentrytime.UpdateResult) vdsoParams { return vdsoParams{} }); err != nil {
		t.Fatalf("updateVDSO: %v", err)
	}
	if !c.inWindow {
		t.Errorf("a Clocks without UpdateHold was not updated inside the write")
	}
}
