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

package nftables

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/defecttest"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Tests for the I-distant nftables sites of ADR 0087: values the netlink
// parsers validate at install time, built here directly.

// expectOneHit runs f, which must not panic, and checks d grew by exactly one.
func expectOneHit(t *testing.T, d *tcpip.Defect, f func()) {
	t.Helper()
	grew := defecttest.Expect(t, d, func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("panicked: %v", r)
			}
		}()
		f()
	})
	if grew != 1 {
		t.Errorf("defect %s hit %d times, want 1", d.Name(), grew)
	}
}

func TestInvalidOperatorStrings(t *testing.T) {
	for _, tc := range []struct {
		name string
		d    *tcpip.Defect
		f    func() string
	}{
		{"bitwise", &tcpip.Defects.NFTBitwiseOp, func() string { return bitwiseOp(99).String() }},
		{"byteorder", &tcpip.Defects.NFTByteorderOp, func() string { return byteorderOp(99).String() }},
		{"comparison", &tcpip.Defects.NFTCmpOp, func() string { return cmpOp(99).String() }},
		{"meta", &tcpip.Defects.NFTMetaKey, func() string { return metaKey(9999).String() }},
		{"range", &tcpip.Defects.NFTRangeOp, func() string { return rngOp(99).String() }},
		{"route", &tcpip.Defects.NFTRouteKey, func() string { return routeKey(99).String() }},
		{"chain type", &tcpip.Defects.NFTChainType, func() string { return BaseChainType(99).String() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expectOneHit(t, tc.d, func() {
				if got := tc.f(); got == "" {
					t.Error("String() is empty, want a text saying the value is invalid")
				}
			})
		})
	}
}

func TestInvalidAddressFamily(t *testing.T) {
	expectOneHit(t, &tcpip.Defects.NFTFamily, func() {
		if got := AfProtocol(stack.AddressFamily(99)); got != linux.NFPROTO_UNSPEC {
			t.Errorf("AfProtocol(invalid) = %d, want NFPROTO_UNSPEC", got)
		}
	})
}

func TestNonStandardPriorityName(t *testing.T) {
	expectOneHit(t, &tcpip.Defects.NFTPriorityName, func() {
		if got := (Priority{value: 5}).GetStandardPriorityName(); got != "" {
			t.Errorf("GetStandardPriorityName() = %q, want empty", got)
		}
	})
}

// TestUnexpectedHookVerdict: a rule that leaves a verdict the hook evaluation
// does not know drops the packet instead of panicking.
func TestUnexpectedHookVerdict(t *testing.T) {
	nf := newNFTablesStd()
	tab, err := nf.AddTable(arbitraryFamily, "test", false)
	if err != nil {
		t.Fatalf("AddTable: %v", err)
	}
	bc, err := nf.AddChainToTable(tab, "base_chain", arbitraryInfoPolicyAccept, "", false, 0, nil, linux.NF_ACCEPT)
	if err != nil {
		t.Fatalf("AddChainToTable: %v", err)
	}
	rule := &Rule{}
	rule.addOperation(mustCreateImmediate(t, linux.NFT_REG_VERDICT, nil, Verdict{Code: 99}))
	if err := bc.RegisterRule(rule, -1); err != nil {
		t.Fatalf("RegisterRule: %v", err)
	}
	pkt := makeArbitraryIPv4Packet()
	expectOneHit(t, &tcpip.Defects.NFTHookVerdict, func() {
		v, err := nf.EvaluateHook(stack.IP, arbitraryHook, pkt, nil /* route */, 0 /* outNICID */)
		if err != nil || v.Code != VC(linux.NF_DROP) {
			t.Errorf("EvaluateHook = %v, %v; want NF_DROP", v, err)
		}
	})
}
