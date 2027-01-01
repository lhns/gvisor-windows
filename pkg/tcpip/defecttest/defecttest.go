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

// Package defecttest makes a Go test binary fail when the netstack hit a
// defect (ADR 0087) that no test expected.
package defecttest

import (
	"fmt"
	"os"
	"sync/atomic"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
)

var expected atomic.Uint64

// Expect runs f and returns how much d grew meanwhile. The growth counts as
// expected, so Main does not fail for it.
func Expect(t testing.TB, d *tcpip.Defect, f func()) uint64 {
	t.Helper()
	before := d.Value()
	f()
	grew := d.Value() - before
	expected.Add(grew)
	return grew
}

// Main runs the tests and exits 1 if a defect counter grew beyond what Expect
// recorded. Use it as `func TestMain(m *testing.M) { defecttest.Main(m) }`.
func Main(m *testing.M) {
	code := m.Run()
	if tcpip.Defects.Total() > expected.Load() {
		fmt.Fprintf(os.Stderr, "netstack defects hit without an expectation (expected %d):\n", expected.Load())
		tcpip.Defects.ForEach(func(d *tcpip.Defect) {
			if v := d.Value(); v != 0 {
				fmt.Fprintf(os.Stderr, "  %s: %d\n", d.Name(), v)
			}
		})
		code = 1
	}
	os.Exit(code)
}
