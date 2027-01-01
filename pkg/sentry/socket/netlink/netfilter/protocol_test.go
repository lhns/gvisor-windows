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

package netfilter

import (
	"testing"

	"gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/defecttest"
	"gvisor.dev/gvisor/pkg/tcpip/nftables"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// TestMain fails the run if the netstack hit a defect (ADR 0087).
func TestMain(m *testing.M) { defecttest.Main(m) }

// newRuleIn returns a table with an empty chain "c" and a rule not yet in it.
func newRuleIn(t *testing.T) (*nftables.NFTables, *nftables.Table, *nftables.Rule) {
	t.Helper()
	nf := nftables.NewNFTables(nil, tcpip.NewStdClock(), rand.RNGFrom(rand.Reader))
	tab, err := nf.CreateTable(stack.IP, "t")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nf.AddChainToTable(tab, "c", nil, "", true, 0, nil, 0); err != nil {
		t.Fatal(err)
	}
	return nf, tab, &nftables.Rule{}
}

// A rule whose dump needs an attribute over 65535 bytes fails the GET with
// EMSGSIZE (nla_put fails in nf_tables_fill_rule_info) and counts as a defect;
// it used to panic in nlmsg.PutAttr.
func TestFillRuleInfoAttrTooLarge(t *testing.T) {
	for _, tc := range []struct {
		name string
		fill func(t *testing.T, nf *nftables.NFTables, tab *nftables.Table, rule *nftables.Rule)
	}{
		{"user data", func(t *testing.T, _ *nftables.NFTables, _ *nftables.Table, rule *nftables.Rule) {
			if err := rule.SetUserData(make([]byte, 70000)); err != nil {
				t.Fatal(err)
			}
		}},
		{"expression list", func(t *testing.T, nf *nftables.NFTables, tab *nftables.Table, rule *nftables.Rule) {
			// Each counter is 44 bytes in the list.
			for i := 0; i < 1600; i++ {
				if err := rule.AddOpFromExprInfo(nf, tab, nftables.ExprInfo{ExprName: "counter"}); err != nil {
					t.Fatal(err)
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nf, tab, rule := newRuleIn(t)
			tc.fill(t, nf, tab, rule)
			chain, err := tab.GetChain("c")
			if err != nil {
				t.Fatal(err)
			}
			if err := chain.RegisterRule(rule, -1); err != nil {
				t.Fatal(err)
			}

			var got *syserr.AnnotatedError
			var panicked any
			grew := defecttest.Expect(t, &tcpip.Defects.NetlinkAttrTooLarge, func() {
				func() {
					defer func() { panicked = recover() }()
					got = fillRuleInfo(rule, &nlmsg.MessageSet{})
				}()
			})
			if panicked != nil {
				t.Fatalf("fillRuleInfo panicked: %v", panicked)
			}
			if got == nil || got.GetError() != syserr.ErrMessageTooLong {
				t.Errorf("fillRuleInfo = %v, want %v", got, syserr.ErrMessageTooLong)
			}
			if grew != 1 {
				t.Errorf("NetlinkAttrTooLarge grew by %d, want 1", grew)
			}
		})
	}
}
