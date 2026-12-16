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
	"time"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

var _ platform.SentryCPUClock = (*Platform)(nil)

// SentryCPUTime implements platform.SentryCPUClock: the user and kernel time
// of runsc.exe, for the Sentry's share of a job-capped cgroup's CPU time in
// cpu.stat (ADR 0065).
func (*Platform) SentryCPUTime() (time.Duration, error) {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(windows.CurrentProcess(), &creation, &exit, &kernel, &user); err != nil {
		return 0, err
	}
	ft := func(f windows.Filetime) int64 { return int64(f.HighDateTime)<<32 | int64(f.LowDateTime) }
	return time.Duration(ft(kernel)+ft(user)) * 100, nil
}
