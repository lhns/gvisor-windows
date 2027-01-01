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

package defects_test

import (
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// TestTargetUnknownHook: an iptables target run at a hook the stack does not
// define drops the packet and counts ipt_hook instead of panicking.
func TestTargetUnknownHook(t *testing.T) {
	const v4 = header.IPv4ProtocolNumber
	const bad = stack.Hook(99)
	for _, tc := range []struct {
		name   string
		target stack.Target
	}{
		{"reject4", &stack.RejectIPv4Target{}},
		{"reject6", &stack.RejectIPv6Target{}},
		{"dnat", &stack.DNATTarget{NetworkProtocol: v4}},
		{"redirect", &stack.RedirectTarget{NetworkProtocol: v4}},
		{"snat", &stack.SNATTarget{NetworkProtocol: v4}},
		{"masquerade", &stack.MasqueradeTarget{NetworkProtocol: v4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := makeL4Packet(false, header.TCPProtocolNumber, false, tcpip.Address{}, tcpip.Address{})
			defer pkt.DecRef()
			expectOneHit(t, &tcpip.Defects.IPTHook, tc.name, func() {
				if v, _ := tc.target.Action(pkt, bad, nil, nil); v != stack.RuleDrop {
					t.Errorf("Action = %d, want RuleDrop", v)
				}
			})
		})
	}
}
