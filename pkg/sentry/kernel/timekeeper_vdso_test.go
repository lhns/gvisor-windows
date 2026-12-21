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
	"errors"
	"testing"
	"time"

	sentrytime "gvisor.dev/gvisor/pkg/sentry/time"
)

// windowWriter stands for VDSOParamPage: open is true between the write's two
// sequence increments, the window in which the vDSO's readers spin. fail makes
// the write fail inside the window, as an unexpected sequence count does.
type windowWriter struct {
	open bool
	fail error
	// clocks, when set, is read with GetTime at each step of WriteHeld that
	// must not run with the clocks locked: a deadlock there hangs the test.
	clocks *sentrytime.CalibratedClocks
	mapped bool // the page was mapped before hold
}

func (w *windowWriter) block(f func() vdsoParams) error {
	w.open = true
	defer func() { w.open = false }()
	f()
	return w.fail
}

func (w *windowWriter) Write(f func() vdsoParams) error { return w.block(f) }

func (w *windowWriter) WriteHeld(hold func() (func() vdsoParams, func())) error {
	if w.clocks != nil {
		w.clocks.GetTime(sentrytime.Monotonic) // (before hold: free)
	}
	w.mapped = true
	f, release := hold()
	defer release()
	return w.block(f)
}

// getTimeWithin reports whether GetTime returns within d (false: the clocks
// are still locked).
func getTimeWithin(c *sentrytime.CalibratedClocks, d time.Duration) bool {
	done := make(chan struct{})
	go func() { c.GetTime(sentrytime.Monotonic); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// The calibrated clocks are sampled and updated before the write window opens,
// after the page is mapped: the window holds only the copy of the parameters,
// never the host clock reads and lock waits of the update (gvisor-windows node
// platform-stub-spin-under-exec-load: guest readers spun for as long as an
// update inside the window took, and starved the Sentry). The clocks are
// unlocked when updateVDSO returns, also when the write fails, so the caller's
// warning (Timekeeper.update) can read them.
func TestUpdateVDSOSamplesOutsideTheWindow(t *testing.T) {
	clocks := sentrytime.NewCalibratedClocks(false)
	if _, ok := sentrytime.Clocks(clocks).(holdingUpdater); !ok {
		t.Fatalf("CalibratedClocks has no UpdateHold: its update runs inside the vDSO write window")
	}
	for _, fail := range []error{nil, errors.New("unexpected VDSOParamPage seq value")} {
		w := &windowWriter{fail: fail, clocks: clocks}
		for i := 0; i < 3; i++ { // (the first updates only collect samples)
			inWindow, locked := false, false
			err := updateVDSO(w, clocks, false, func(res sentrytime.UpdateResult) vdsoParams {
				inWindow = w.open
				locked = !getTimeWithin(clocks, 100*time.Millisecond)
				return vdsoParams{}
			})
			if err != fail {
				t.Fatalf("updateVDSO = %v, want %v", err, fail)
			}
			if !w.mapped || !inWindow {
				t.Fatalf("page mapped %v, parameters computed inside the write %v; want both", w.mapped, inWindow)
			}
			if !locked {
				t.Errorf("the clocks were readable inside the write: the Sentry could use parameters the vDSO does not have")
			}
			if !getTimeWithin(clocks, 5*time.Second) {
				t.Fatalf("the clocks are still locked after updateVDSO returned (write error %v)", fail)
			}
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
