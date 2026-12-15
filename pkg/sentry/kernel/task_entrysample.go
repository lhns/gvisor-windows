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
	"math"

	"gvisor.dev/gvisor/pkg/gohacks"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// The Sentry time of a task's entries, estimated from a random sample of them
// (ADR 0064). The ticker splits the Sentry's CPU time over tasks by entries
// times this estimate.
//
// A sampled entry is measured from the return out of Switch to the next call
// of Switch, in the task's run time (so a block, a stop or a cpu.max throttle
// in between does not count), plus the time the Switch that ended it spent
// outside application code (systrap: the handoff to a stub thread and the
// time until the Sentry noticed the trap, where the dispatcher spins or a
// futex wakes). The second part is the Sentry's machinery per round trip,
// which is what makes a loop of cheap system calls costly for the Sentry;
// the first is the system call's own work.

const (
	// entrySampleMean is the mean number of entries between samples.
	entrySampleMean = 64
	// entrySamplesTrusted is how many samples a task needs before its own
	// estimate is used; before, the average of all samples is. An average
	// of fewer is dominated by the first samples.
	entrySamplesTrusted = 8
	// entryEstimateShift sets the moving average's weight of a new sample,
	// 1/8: it follows a task whose mix of calls changes within about 8
	// samples (some 500 entries) and smooths single outliers.
	entryEstimateShift = 3
)

// nextEntrySkip returns the number of entries until the next sample: a
// geometric distribution with mean entrySampleMean (an exponential, rounded
// down), so that a periodic pattern of calls cannot line up with the samples.
//
// Preconditions: The caller must be running on the task goroutine.
func (t *Task) nextEntrySkip() int64 {
	x := t.entryRand
	if x == 0 {
		x = (uint64(gohacks.Nanotime())*0x9e3779b97f4a7c15)>>1 | 1
	}
	// xorshift64.
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	t.entryRand = x
	u := float64(x>>11) / (1 << 53) // [0, 1)
	return int64(-math.Log(1-u) * entrySampleMean)
}

// ownRunTime returns the time the task goroutine has run (ADR 0061) at now.
//
// Preconditions: The caller must be running on the task goroutine.
func (t *Task) ownRunTime(now int64) int64 {
	total := t.runTotal.RacyLoad()
	if since := t.runSince.RacyLoad(); since != 0 {
		total += now - since
	}
	return total
}

// startEntrySample starts measuring the entry the task just made.
//
// Preconditions: The caller must be running on the task goroutine.
func (t *Task) startEntrySample() {
	t.entrySkip = t.nextEntrySkip()
	t.entrySampleOver = 0
	if so, ok := t.p.(platform.SwitchOverhead); ok {
		t.entrySampleOver = int64(so.LastSwitchOverhead())
	}
	t.entrySampleRun = t.ownRunTime(gohacks.Nanotime())
	t.entrySampling = true
}

// endEntrySample ends the measurement before the task enters application code
// again.
//
// Preconditions: The caller must be running on the task goroutine.
func (t *Task) endEntrySample() {
	t.entrySampling = false
	d := t.ownRunTime(gohacks.Nanotime()) - t.entrySampleRun + t.entrySampleOver
	if d < 0 {
		return
	}
	n := t.entrySamples.RacyLoad() + 1
	est := uint64(d)
	if n > 1 {
		old := t.entryEstimate.RacyLoad()
		est = uint64(int64(old) + (d-int64(old))>>entryEstimateShift)
	}
	t.entryEstimate.StoreRelaxed(est)
	t.entrySampleSum.StoreRelaxed(t.entrySampleSum.RacyLoad() + uint64(d))
	t.entrySamples.StoreRelaxed(n)
}
