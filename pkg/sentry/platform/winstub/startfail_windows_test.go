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
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"gvisor.dev/gvisor/pkg/sentry/platform"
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

// The start-up check names its cause and the fallback.
func TestSelfTestMessage(t *testing.T) {
	cause := fmt.Errorf("the stub did not start (exit 0xc0000142)")
	m := selfTestMessage(sbAppContainer, cause)
	for _, want := range []string{"appcontainer", cause.Error(), "WINSTUB_SANDBOX=lockdown"} {
		if !strings.Contains(m, want) {
			t.Errorf("appcontainer: %q lacks %q", m, want)
		}
	}
	if m := selfTestMessage(sbLockdown, cause); strings.Contains(m, "WINSTUB_SANDBOX=lockdown") || !strings.Contains(m, "WINSTUB_SANDBOX=off") {
		t.Errorf("lockdown: %q", m)
	}
	blocked := fmt.Errorf("CreateProcess: %w", windows.ERROR_VIRUS_INFECTED)
	if m := selfTestMessage(sbAppContainer, blocked); !strings.Contains(m, "antivirus") {
		t.Errorf("blocked stub: %q", m)
	}
}

// New fails with that message when the stub of the start-up check cannot start.
func TestSelfTestFailure(t *testing.T) {
	if os.Getenv("WINSTUB_SANDBOX") == "off" {
		t.Skip("no start-up check without a sandbox")
	}
	selfTestHook = func() error { return fmt.Errorf("forced") }
	defer func() { selfTestHook = nil }()
	p, err := New(platform.Options{})
	if err == nil {
		p.Close()
		t.Fatal("New succeeded")
	}
	if !strings.Contains(err.Error(), "start-up check") || !strings.Contains(err.Error(), "forced") {
		t.Errorf("error %q", err)
	}
}

// WINSTUB_RESERVE_CREATE=0 without WINSTUB_SANDBOX refuses to start and names the
// fallback (ADR 0054); with the sandbox chosen it starts.
func TestNoReserveNeedsSandbox(t *testing.T) {
	saved := reserveCreate
	reserveCreate = false
	defer func() { reserveCreate = saved }()
	t.Setenv("WINSTUB_SANDBOX", "")
	_, err := parseSandbox()
	if noReserveSandbox == "" {
		if err == nil || !strings.Contains(err.Error(), "WINSTUB_SANDBOX=lockdown") {
			t.Errorf("no sandbox: %v", err)
		}
	} else if err != nil {
		t.Errorf("no sandbox (fallback %s): %v", noReserveSandbox, err)
	}
	t.Setenv("WINSTUB_SANDBOX", "lockdown")
	if sb, err := parseSandbox(); err != nil || sb.variant != sbLockdown {
		t.Errorf("lockdown: %v", err)
	}
	t.Setenv("WINSTUB_SANDBOX", "appcontainer")
	if _, err := parseSandbox(); err == nil {
		t.Errorf("appcontainer without the reserved creation started")
	}
}
