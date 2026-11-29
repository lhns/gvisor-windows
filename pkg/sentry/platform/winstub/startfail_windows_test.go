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
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// A stub blocked by an antivirus program is named as such (the kernel reports
// only ENOMEM).
func TestStartFailureMessage(t *testing.T) {
	blocked := fmt.Errorf("CreateProcess: %w", windows.ERROR_VIRUS_INFECTED)
	if m := startFailureMessage(blocked); !strings.Contains(m, "antivirus") || !strings.Contains(m, blocked.Error()) {
		t.Errorf("blocked stub: %q", m)
	}
	if m := startFailureMessage(fmt.Errorf("winstub: the stub did not start")); strings.Contains(m, "antivirus") {
		t.Errorf("other failure: %q", m)
	}
}
