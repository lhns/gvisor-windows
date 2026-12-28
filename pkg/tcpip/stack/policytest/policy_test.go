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

// Package policytest tests netstack policy routing (ADR 0082) from outside the
// stack package.
package policytest

import (
	"net/netip"
	"reflect"
	"sort"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	nicLo    tcpip.NICID = 1
	nicEth0  tcpip.NICID = 2
	nicWlan0 tcpip.NICID = 3
)

var (
	v4        = header.IPv4ProtocolNumber
	v6        = header.IPv6ProtocolNumber
	gwMain    = netip.MustParseAddr("10.0.0.1")
	gwA       = netip.MustParseAddr("10.0.0.9")
	gwB       = netip.MustParseAddr("10.0.0.8")
	gwWlan    = netip.MustParseAddr("192.168.1.1")
	remote    = netip.MustParseAddr("8.8.8.8")
	otherDst  = netip.MustParseAddr("1.1.1.1")
	localEth0 = netip.MustParseAddr("10.0.0.2")
	anyPrefix = netip.MustParsePrefix("0.0.0.0/0")
)

// newStack returns a stack with lo, eth0 (10.0.0.2/24) and wlan0
// (192.168.1.2/24) and the docker-like main table: default via eth0.
func newStack(t testing.TB) *stack.Stack {
	t.Helper()
	st := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
	})
	t.Cleanup(st.Destroy)
	if err := st.CreateNICWithOptions(nicLo, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
		t.Fatalf("CreateNIC lo: %v", err)
	}
	addNIC(t, st, nicEth0, "eth0", "10.0.0.2")
	addNIC(t, st, nicWlan0, "wlan0", "192.168.1.2")
	st.AddRoute(tcpip.Route{Destination: anyPrefix, Gateway: gwMain, NIC: nicEth0})
	return st
}

func addNIC(t testing.TB, st *stack.Stack, id tcpip.NICID, name, addr string) {
	t.Helper()
	if err := st.CreateNICWithOptions(id, channel.New(0, 1500, ""), stack.NICOptions{Name: name}); err != nil {
		t.Fatalf("CreateNIC %s: %v", name, err)
	}
	pa := tcpip.ProtocolAddress{
		Protocol:          v4,
		AddressWithPrefix: netip.PrefixFrom(netip.MustParseAddr(addr), 24),
	}
	if err := st.AddProtocolAddress(id, pa, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress %s: %v", name, err)
	}
}

// rule returns a rule with the "any" selectors set and the given priority.
func rule(prio uint32, action stack.RuleAction) stack.RouteRule {
	return stack.RouteRule{Priority: prio, Action: action, UIDEnd: ^uint32(0), SuppressPrefixlen: -1}
}

func toTable(prio, table uint32) stack.RouteRule {
	r := rule(prio, stack.RuleToTable)
	r.Table = table
	return r
}

// addRules inserts rules after the existing ones, keeping priority order.
func addRules(t testing.TB, st *stack.Stack, rules ...stack.RouteRule) {
	t.Helper()
	err := st.UpdateRouteRules(v4, func(cur []stack.RouteRule) ([]stack.RouteRule, tcpip.Error) {
		cur = append(cur, rules...)
		sort.SliceStable(cur, func(i, j int) bool { return cur[i].Priority < cur[j].Priority })
		return cur, nil
	})
	if err != nil {
		t.Fatalf("UpdateRouteRules: %v", err)
	}
}

func setRules(t testing.TB, st *stack.Stack, rules ...stack.RouteRule) {
	t.Helper()
	err := st.UpdateRouteRules(v4, func([]stack.RouteRule) ([]stack.RouteRule, tcpip.Error) {
		return rules, nil
	})
	if err != nil {
		t.Fatalf("UpdateRouteRules: %v", err)
	}
}

func defaultVia(table uint32, gw netip.Addr, nic tcpip.NICID, metric uint32) tcpip.Route {
	return tcpip.Route{Destination: anyPrefix, Gateway: gw, NIC: nic, Table: table, Metric: metric}
}

// lookup runs FindRoute and returns the next hop and outgoing NIC.
func lookup(st *stack.Stack, key stack.RouteKey, oif tcpip.NICID, local, dst netip.Addr) (gw netip.Addr, nic tcpip.NICID, err tcpip.Error) {
	r, err := st.FindRouteWithKey(key, oif, local, dst, v4, false)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	defer r.Release()
	return r.NextHop(), r.OutgoingNIC(), nil
}

func wantGW(t *testing.T, st *stack.Stack, key stack.RouteKey, oif tcpip.NICID, local, dst, want netip.Addr) {
	t.Helper()
	gw, _, err := lookup(st, key, oif, local, dst)
	if err != nil {
		t.Fatalf("lookup(%+v, oif %d, %s): %v", key, oif, dst, err)
	}
	if gw != want {
		t.Errorf("lookup(%+v, oif %d, %s) next hop = %s, want %s", key, oif, dst, gw, want)
	}
}

func wantErr(t *testing.T, st *stack.Stack, key stack.RouteKey, oif tcpip.NICID, dst netip.Addr, want tcpip.Error) {
	t.Helper()
	_, _, err := lookup(st, key, oif, netip.Addr{}, dst)
	if err == nil || reflect.TypeOf(err) != reflect.TypeOf(want) {
		t.Errorf("lookup(%+v, oif %d, %s) error = %v, want %T", key, oif, dst, err, want)
	}
}

func sockWith(mark, uid uint32) *tcpip.SocketOptions {
	var so tcpip.SocketOptions
	so.SetMark(mark)
	so.SetUID(uid)
	return &so
}

func TestDefaultRules(t *testing.T) {
	st := newStack(t)
	v4rules := st.RouteRules(v4)
	if want := stack.DefaultRouteRules(v4); !reflect.DeepEqual(v4rules, want) {
		t.Errorf("RouteRules(v4) = %+v, want %+v", v4rules, want)
	}
	wantPrios := func(rules []stack.RouteRule, prios ...uint32) {
		t.Helper()
		var got []uint32
		for _, r := range rules {
			got = append(got, r.Priority)
		}
		if !reflect.DeepEqual(got, prios) {
			t.Errorf("priorities = %v, want %v", got, prios)
		}
	}
	wantPrios(v4rules, 0, 32766, 32767)
	wantPrios(st.RouteRules(v6), 0, 32766)
	if got := v4rules[0].Table; got != stack.RouteTableLocal {
		t.Errorf("rule 0 table = %d, want local", got)
	}
	// The result is a copy.
	v4rules[0].Priority = 5
	if got := st.RouteRules(v4)[0].Priority; got != 0 {
		t.Errorf("RouteRules aliases the stack's list: priority %d", got)
	}
}

func TestPolicyActivation(t *testing.T) {
	st := newStack(t)
	active := func(want bool, why string) {
		t.Helper()
		if got := st.PolicyRoutingActive(); got != want {
			t.Errorf("%s: PolicyRoutingActive = %v, want %v", why, got, want)
		}
	}
	active(false, "default")

	// A route in a non-main table.
	st.AddRoute(defaultVia(100, gwA, nicEth0, 0))
	active(true, "table 100 route")
	st.RemoveRoutes(func(r tcpip.Route) bool { return r.Table == 100 })
	active(false, "table 100 removed")

	// A non-unicast route in main.
	st.AddRoute(tcpip.Route{Destination: netip.MustParsePrefix("192.0.2.0/24"), Type: tcpip.RouteUnreachable})
	active(true, "unreachable route in main")
	st.RemoveRoutes(func(r tcpip.Route) bool { return r.Type != tcpip.RouteUnicast })
	active(false, "unreachable route removed")

	// A rule that differs from the defaults, and back.
	addRules(t, st, toTable(100, 100))
	active(true, "extra rule")
	setRules(t, st, stack.DefaultRouteRules(v4)...)
	active(false, "rules reverted")

	// IPv6 rules count too.
	err := st.UpdateRouteRules(v6, func(cur []stack.RouteRule) ([]stack.RouteRule, tcpip.Error) {
		return []stack.RouteRule{cur[0], toTable(100, 100), cur[1]}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	active(true, "extra v6 rule")
	err = st.UpdateRouteRules(v6, func([]stack.RouteRule) ([]stack.RouteRule, tcpip.Error) {
		return stack.DefaultRouteRules(v6), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	active(false, "v6 rules reverted")

	// Unsorted rules are refused.
	err = st.UpdateRouteRules(v4, func([]stack.RouteRule) ([]stack.RouteRule, tcpip.Error) {
		return []stack.RouteRule{toTable(10, 0), toTable(5, 0)}, nil
	})
	if _, ok := err.(*tcpip.ErrInvalidOptionValue); !ok {
		t.Errorf("unsorted rules: error = %v, want ErrInvalidOptionValue", err)
	}
}

// With no policy the lookup is the main table walk.
func TestDefaultPathUnchanged(t *testing.T) {
	st := newStack(t)
	wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwMain)
	wantGW(t, st, stack.RouteKey{Sock: sockWith(0x1234, 77)}, 0, netip.Addr{}, remote, gwMain)
	// FindRoute equals FindRouteWithKey with a zero key.
	r, err := st.FindRoute(0, netip.Addr{}, remote, v4, false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Release()
	if r.NextHop() != gwMain {
		t.Errorf("FindRoute next hop = %s, want %s", r.NextHop(), gwMain)
	}
}

func TestRuleMatching(t *testing.T) {
	someSrc := netip.MustParsePrefix("10.0.0.0/24")
	farSrc := netip.MustParsePrefix("172.16.0.0/12")
	for _, tc := range []struct {
		name  string
		mod   func(*stack.RouteRule)
		key   stack.RouteKey
		oif   tcpip.NICID
		local netip.Addr
		dst   netip.Addr
		match bool
	}{
		{name: "no selector", mod: func(*stack.RouteRule) {}, dst: remote, match: true},
		{name: "mark equal", mod: func(r *stack.RouteRule) { r.Mark, r.MarkMask = 0x64, 0xffff }, key: stack.RouteKey{Sock: sockWith(0x10064, 0)}, dst: remote, match: true},
		{name: "mark masked out bits ignored", mod: func(r *stack.RouteRule) { r.Mark, r.MarkMask = 0x64, 0xffff }, key: stack.RouteKey{Sock: sockWith(0xabcd0064, 0)}, dst: remote, match: true},
		{name: "mark differs", mod: func(r *stack.RouteRule) { r.Mark, r.MarkMask = 0x64, 0xffff }, key: stack.RouteKey{Sock: sockWith(0x65, 0)}, dst: remote},
		{name: "mark 0 with mask and no socket", mod: func(r *stack.RouteRule) { r.Mark, r.MarkMask = 0, 0xffff }, dst: remote, match: true},
		{name: "mark 0 mask but marked", mod: func(r *stack.RouteRule) { r.Mark, r.MarkMask = 0, 0xffff }, key: stack.RouteKey{Sock: sockWith(1, 0)}, dst: remote},
		{name: "uid in range", mod: func(r *stack.RouteRule) { r.UIDStart, r.UIDEnd = 10000, 19999 }, key: stack.RouteKey{Sock: sockWith(0, 10123)}, dst: remote, match: true},
		{name: "uid at range end", mod: func(r *stack.RouteRule) { r.UIDStart, r.UIDEnd = 10000, 19999 }, key: stack.RouteKey{Sock: sockWith(0, 19999)}, dst: remote, match: true},
		{name: "uid above range", mod: func(r *stack.RouteRule) { r.UIDStart, r.UIDEnd = 10000, 19999 }, key: stack.RouteKey{Sock: sockWith(0, 20000)}, dst: remote},
		{name: "uid 0-0 root", mod: func(r *stack.RouteRule) { r.UIDStart, r.UIDEnd = 0, 0 }, key: stack.RouteKey{Sock: sockWith(0, 0)}, dst: remote, match: true},
		{name: "uid 0-0 other", mod: func(r *stack.RouteRule) { r.UIDStart, r.UIDEnd = 0, 0 }, key: stack.RouteKey{Sock: sockWith(0, 1)}, dst: remote},
		{name: "uid 0-0 without socket", mod: func(r *stack.RouteRule) { r.UIDStart, r.UIDEnd = 0, 0 }, dst: remote, match: true},
		{name: "iif lo, local traffic", mod: func(r *stack.RouteRule) { r.IIFName = "lo" }, dst: remote, match: true},
		{name: "iif lo, forwarded from eth0", mod: func(r *stack.RouteRule) { r.IIFName = "lo" }, key: stack.RouteKey{IIF: nicEth0}, dst: remote},
		{name: "iif eth0, forwarded from eth0", mod: func(r *stack.RouteRule) { r.IIFName = "eth0" }, key: stack.RouteKey{IIF: nicEth0}, dst: remote, match: true},
		{name: "iif eth0, local traffic", mod: func(r *stack.RouteRule) { r.IIFName = "eth0" }, dst: remote},
		{name: "iif missing device", mod: func(r *stack.RouteRule) { r.IIFName = "nope0" }, dst: remote},
		{name: "oif eth0 bound", mod: func(r *stack.RouteRule) { r.OIFName = "eth0" }, oif: nicEth0, dst: remote, match: true},
		{name: "oif eth0 unbound socket", mod: func(r *stack.RouteRule) { r.OIFName = "eth0" }, dst: remote},
		{name: "oif other device", mod: func(r *stack.RouteRule) { r.OIFName = "wlan0" }, oif: nicEth0, dst: remote},
		{name: "oif missing device", mod: func(r *stack.RouteRule) { r.OIFName = "nope0" }, oif: nicEth0, dst: remote},
		{name: "dst prefix", mod: func(r *stack.RouteRule) { r.Dst = netip.MustParsePrefix("8.8.8.0/24") }, dst: remote, match: true},
		{name: "dst prefix miss", mod: func(r *stack.RouteRule) { r.Dst = netip.MustParsePrefix("8.8.8.0/24") }, dst: otherDst},
		{name: "src prefix", mod: func(r *stack.RouteRule) { r.Src = someSrc }, local: localEth0, dst: remote, match: true},
		{name: "src prefix miss", mod: func(r *stack.RouteRule) { r.Src = farSrc }, local: localEth0, dst: remote},
		{name: "src prefix unspecified source", mod: func(r *stack.RouteRule) { r.Src = someSrc }, dst: remote},
		{name: "invert of a match", mod: func(r *stack.RouteRule) { r.Dst = netip.MustParsePrefix("8.8.8.0/24"); r.Invert = true }, dst: remote},
		{name: "invert of a miss", mod: func(r *stack.RouteRule) { r.Dst = netip.MustParsePrefix("8.8.8.0/24"); r.Invert = true }, dst: otherDst, match: true},
		{name: "all selectors", mod: func(r *stack.RouteRule) {
			r.Mark, r.MarkMask = 0x64, 0xffff
			r.UIDStart, r.UIDEnd = 5, 5
			r.IIFName, r.OIFName = "lo", "eth0"
		}, key: stack.RouteKey{Sock: sockWith(0x64, 5)}, oif: nicEth0, dst: remote, match: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newStack(t)
			st.AddRoute(defaultVia(100, gwA, nicEth0, 0))
			r := toTable(100, 100)
			tc.mod(&r)
			addRules(t, st, r)
			want := gwMain
			if tc.match {
				want = gwA
			}
			wantGW(t, st, tc.key, tc.oif, tc.local, tc.dst, want)
		})
	}
}

func TestActions(t *testing.T) {
	newPolicyStack := func(t *testing.T) *stack.Stack {
		st := newStack(t)
		st.AddRoute(defaultVia(100, gwA, nicEth0, 0))
		return st
	}
	t.Run("unreachable rule", func(t *testing.T) {
		st := newPolicyStack(t)
		addRules(t, st, rule(50, stack.RuleUnreachable))
		wantErr(t, st, stack.RouteKey{}, 0, remote, &tcpip.ErrNetworkUnreachable{})
	})
	t.Run("prohibit rule", func(t *testing.T) {
		st := newPolicyStack(t)
		addRules(t, st, rule(50, stack.RuleProhibit))
		wantErr(t, st, stack.RouteKey{}, 0, remote, &tcpip.ErrPermissionDenied{})
	})
	t.Run("blackhole rule", func(t *testing.T) {
		st := newPolicyStack(t)
		addRules(t, st, rule(50, stack.RuleBlackhole))
		wantErr(t, st, stack.RouteKey{}, 0, remote, &tcpip.ErrInvalidOptionValue{})
	})
	t.Run("nop rule", func(t *testing.T) {
		st := newPolicyStack(t)
		addRules(t, st, rule(50, stack.RuleNop), toTable(100, 100))
		wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwA)
	})
	t.Run("goto skips rules", func(t *testing.T) {
		st := newPolicyStack(t)
		st.AddRoute(defaultVia(200, gwB, nicEth0, 0))
		g := rule(50, stack.RuleGoto)
		g.Goto = 300
		addRules(t, st, g, toTable(100, 100), rule(200, stack.RuleUnreachable), toTable(300, 200))
		wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwB)
	})
	t.Run("goto to a priority without a rule lands on the next higher one", func(t *testing.T) {
		st := newPolicyStack(t)
		g := rule(50, stack.RuleGoto)
		g.Goto = 150
		addRules(t, st, g, rule(100, stack.RuleUnreachable), toTable(200, 100))
		wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwA)
	})
	t.Run("nothing matches", func(t *testing.T) {
		st := newPolicyStack(t)
		setRules(t, st, toTable(100, 7))
		wantErr(t, st, stack.RouteKey{}, 0, remote, &tcpip.ErrNetworkUnreachable{})
	})
	t.Run("missing table falls through", func(t *testing.T) {
		st := newPolicyStack(t)
		addRules(t, st, toTable(50, 4242))
		wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwMain)
	})
	for _, tc := range []struct {
		name string
		typ  tcpip.RouteType
		want tcpip.Error
	}{
		{"unreachable route", tcpip.RouteUnreachable, &tcpip.ErrHostUnreachable{}},
		{"prohibit route", tcpip.RouteProhibit, &tcpip.ErrPermissionDenied{}},
		{"blackhole route", tcpip.RouteBlackhole, &tcpip.ErrInvalidOptionValue{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newStack(t)
			st.AddRoute(tcpip.Route{Destination: netip.MustParsePrefix("8.8.8.0/24"), Table: 100, Type: tc.typ})
			st.AddRoute(defaultVia(100, gwA, nicEth0, 0))
			addRules(t, st, toTable(50, 100))
			wantErr(t, st, stack.RouteKey{}, 0, remote, tc.want)
			// Other destinations still use the table's unicast default.
			wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, otherDst, gwA)
			// Non-unicast routes match any oif; with an oif the IPv4 on-link
			// fallback then takes over (see TestOnLinkFallback).
			wantErr(t, st, stack.RouteKey{}, 0, remote, tc.want)
		})
	}
	t.Run("throw route falls through", func(t *testing.T) {
		st := newPolicyStack(t)
		st.AddRoute(tcpip.Route{Destination: netip.MustParsePrefix("8.8.8.0/24"), Table: 100, Type: tcpip.RouteThrow})
		addRules(t, st, toTable(50, 100))
		// The throw route ends table 100; main answers.
		wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwMain)
		wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, otherDst, gwA)
	})
	t.Run("throw route in main", func(t *testing.T) {
		st := newStack(t)
		st.AddRoute(tcpip.Route{Destination: netip.MustParsePrefix("8.8.8.0/24"), Type: tcpip.RouteThrow})
		if !st.PolicyRoutingActive() {
			t.Fatal("policy not active")
		}
		// Main throws, table default (253) is empty: nothing matches.
		wantErr(t, st, stack.RouteKey{}, 0, remote, &tcpip.ErrNetworkUnreachable{})
		wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, otherDst, gwMain)
	})
}

func TestPriorityOrder(t *testing.T) {
	st := newStack(t)
	st.AddRoute(defaultVia(100, gwA, nicEth0, 0))
	st.AddRoute(defaultVia(200, gwB, nicEth0, 0))
	// Installed in the wrong order on purpose; addRules sorts.
	addRules(t, st, toTable(200, 200), toTable(100, 100))
	wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwA)
	// Equal priorities keep their list order.
	setRules(t, st, toTable(100, 200), toTable(100, 100))
	wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwB)
}

func TestMetricOrder(t *testing.T) {
	st := newStack(t)
	st.AddRoute(defaultVia(100, gwA, nicEth0, 200))
	st.AddRoute(defaultVia(100, gwB, nicEth0, 100))
	addRules(t, st, toTable(50, 100))
	wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwB)
	// Same metric: insertion order.
	st.AddRoute(defaultVia(100, gwWlan, nicEth0, 100))
	wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwB)
	// A longer prefix wins over a better metric.
	st.AddRoute(tcpip.Route{Destination: netip.MustParsePrefix("8.8.0.0/16"), Gateway: gwA, NIC: nicEth0, Table: 100, Metric: 900})
	wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwA)
	// GetAllRoutes lists main first, then table 100 in lookup order.
	all := st.GetAllRoutes()
	if len(all) != 5 || all[0].Table != 0 {
		t.Fatalf("GetAllRoutes = %v", all)
	}
	var got []netip.Addr
	for _, r := range all[1:] {
		got = append(got, r.Gateway)
	}
	if want := []netip.Addr{gwA, gwB, gwWlan, gwA}; !reflect.DeepEqual(got, want) {
		t.Errorf("table 100 order = %v, want %v", got, want)
	}
}

func TestOIFSkipping(t *testing.T) {
	st := newStack(t)
	st.AddRoute(defaultVia(100, gwA, nicEth0, 0))
	st.AddRoute(defaultVia(100, gwWlan, nicWlan0, 50))
	addRules(t, st, toTable(50, 100))
	wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwA)
	wantGW(t, st, stack.RouteKey{}, nicEth0, netip.Addr{}, remote, gwA)
	// Bound to wlan0: the better eth0 route is skipped.
	gw, nic, err := lookup(st, stack.RouteKey{}, nicWlan0, netip.Addr{}, remote)
	if err != nil || nic != nicWlan0 || gw != gwWlan {
		t.Errorf("bound to wlan0: gw %s nic %d err %v", gw, nic, err)
	}
}

func TestReplaceRoutePerTable(t *testing.T) {
	st := newStack(t)
	st.AddRoute(defaultVia(100, gwA, nicEth0, 0))
	st.ReplaceRoute(defaultVia(100, gwB, nicEth0, 0))
	st.ReplaceRoute(defaultVia(200, gwA, nicEth0, 0))
	var n100, n200, nMain int
	for _, r := range st.GetAllRoutes() {
		switch r.Table {
		case 0:
			nMain++
		case 100:
			n100++
			if r.Gateway != gwB {
				t.Errorf("table 100 gateway = %s, want %s", r.Gateway, gwB)
			}
		case 200:
			n200++
		}
	}
	if nMain != 1 || n100 != 1 || n200 != 1 {
		t.Errorf("routes per table: main %d, 100: %d, 200: %d; want 1 each", nMain, n100, n200)
	}
	if got := len(st.GetRouteTable()); got != 1 {
		t.Errorf("GetRouteTable has %d routes, want main only (1)", got)
	}
}

func TestNameBinding(t *testing.T) {
	st := newStack(t)
	st.AddRoute(defaultVia(100, gwA, nicEth0, 0))
	r := toTable(50, 100)
	r.OIFName = "usb0"
	addRules(t, st, r)
	const usb tcpip.NICID = 9
	// The device does not exist yet: the rule never matches.
	wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwMain)

	// CreateNIC binds the name: bound to usb0, the table's eth0 route is
	// skipped and the usb0 one answers.
	addNIC(t, st, usb, "usb0", "172.20.0.2")
	st.AddRoute(defaultVia(100, gwB, usb, 0))
	wantGW(t, st, stack.RouteKey{}, usb, netip.Addr{}, remote, gwB)

	// SetNICName unbinds and rebinds.
	if err := st.SetNICName(usb, "usb1"); err != nil {
		t.Fatal(err)
	}
	if gw, _, _ := lookup(st, stack.RouteKey{}, usb, netip.Addr{}, remote); gw == gwB {
		t.Errorf("rule still matches after the NIC was renamed away")
	}
	if err := st.SetNICName(usb, "usb0"); err != nil {
		t.Fatal(err)
	}
	wantGW(t, st, stack.RouteKey{}, usb, netip.Addr{}, remote, gwB)

	// RemoveNIC unbinds and purges the NIC's routes from every table.
	if err := st.RemoveNIC(usb); err != nil {
		t.Fatal(err)
	}
	for _, rt := range st.GetAllRoutes() {
		if rt.NIC == usb {
			t.Errorf("route %v survived RemoveNIC", rt)
		}
	}
	// A new NIC with the same name binds to the new id.
	const usb2 tcpip.NICID = 10
	addNIC(t, st, usb2, "usb0", "172.21.0.2")
	st.AddRoute(defaultVia(100, gwB, usb2, 0))
	wantGW(t, st, stack.RouteKey{}, usb2, netip.Addr{}, remote, gwB)
}

func TestRemoveNICPurgesAllTables(t *testing.T) {
	st := newStack(t)
	for _, table := range []uint32{0, 100, 200, 300} {
		st.AddRoute(tcpip.Route{Destination: netip.MustParsePrefix("192.168.7.0/24"), NIC: nicWlan0, Table: table})
	}
	st.AddRoute(tcpip.Route{Destination: netip.MustParsePrefix("192.0.2.0/24"), Table: 100, Type: tcpip.RouteUnreachable})
	if err := st.RemoveNIC(nicWlan0); err != nil {
		t.Fatal(err)
	}
	for _, r := range st.GetAllRoutes() {
		if r.NIC == nicWlan0 {
			t.Errorf("route %v survived", r)
		}
	}
	// The NIC-less unreachable route stays, so the policy stays active.
	if !st.PolicyRoutingActive() {
		t.Errorf("policy inactive although table 100 still holds a route")
	}
	st.RemoveRoutes(func(r tcpip.Route) bool { return r.Table != 0 })
	if st.PolicyRoutingActive() {
		t.Errorf("policy active with only main routes")
	}
}

// netdRules is the rule set netd installs for one network on eth0 with table
// 1002 (ADR 0082, simplified to what the lookup can tell apart).
func netdRules() []stack.RouteRule {
	const eth0Table = 1002
	var rules []stack.RouteRule
	add := func(prio uint32, f func(*stack.RouteRule)) {
		r := toTable(prio, eth0Table)
		f(&r)
		rules = append(rules, r)
	}
	add(10000, func(r *stack.RouteRule) { r.Table = 1000; r.Mark, r.MarkMask = 0xc0000, 0xd0000 })
	add(10500, func(r *stack.RouteRule) { r.Table = 1001; r.Mark, r.MarkMask = 0x20000, 0x20000 })
	add(11000, func(r *stack.RouteRule) { r.IIFName, r.OIFName, r.UIDStart, r.UIDEnd = "lo", "eth0", 0, 0 })
	add(12000, func(r *stack.RouteRule) { r.Table = 1003; r.Mark, r.MarkMask = 0x10000, 0x10000; r.IIFName = "lo" })
	add(13000, func(r *stack.RouteRule) { r.Mark, r.MarkMask = 0x10063, 0x1ffff; r.IIFName = "tun0" })
	add(14000, func(r *stack.RouteRule) { r.Mark, r.MarkMask = 0x10063, 0x1ffff; r.IIFName = "lo" })
	add(15000, func(r *stack.RouteRule) { r.Mark, r.MarkMask = 0x10064, 0x1ffff; r.OIFName = "wlan0" })
	add(16000, func(r *stack.RouteRule) { r.Mark, r.MarkMask = 0x10064, 0x1ffff; r.IIFName = "lo" })
	add(17000, func(r *stack.RouteRule) { r.Table = 1003; r.Mark, r.MarkMask = 0x10064, 0x1ffff; r.IIFName = "tun0" })
	add(20000, func(r *stack.RouteRule) { r.Table = 1003; r.UIDStart, r.UIDEnd = 10000, 19999 })
	add(31000, func(r *stack.RouteRule) { r.Mark, r.MarkMask = 0, 0xffff; r.IIFName = "lo" })
	rules = append(rules, rule(32000, stack.RuleUnreachable))
	return rules
}

func newNetdStack(t testing.TB) *stack.Stack {
	st := newStack(t)
	// netd leaves main without a default route; the default lives in 1002.
	st.RemoveRoutes(func(r tcpip.Route) bool { return r.Table == 0 })
	st.AddRoute(defaultVia(1002, gwMain, nicEth0, 0))
	setRules(t, st, netdRules()...)
	return st
}

func TestNetdRuleSet(t *testing.T) {
	st := newNetdStack(t)
	if n := len(st.RouteRules(v4)); n != 12 {
		t.Fatalf("%d rules, want 12", n)
	}
	// Unmarked socket of an app: rule 31000.
	wantGW(t, st, stack.RouteKey{Sock: sockWith(0, 10123)}, 0, netip.Addr{}, remote, gwMain)
	// Marked for network 100: rule 16000.
	wantGW(t, st, stack.RouteKey{Sock: sockWith(0x10064, 10123)}, 0, netip.Addr{}, remote, gwMain)
	// uid 0 bound to eth0: rule 11000.
	wantGW(t, st, stack.RouteKey{Sock: sockWith(0, 0)}, nicEth0, netip.Addr{}, remote, gwMain)
	// A mark no rule knows: 32000 unreachable.
	wantErr(t, st, stack.RouteKey{Sock: sockWith(0x10065, 10123)}, 0, remote, &tcpip.ErrNetworkUnreachable{})
	// Forwarded traffic from eth0 matches no iif lo rule.
	wantErr(t, st, stack.RouteKey{IIF: nicEth0}, 0, remote, &tcpip.ErrNetworkUnreachable{})
	// uid 0, not bound to a device, unmarked: 31000.
	wantGW(t, st, stack.RouteKey{Sock: sockWith(0, 0)}, 0, netip.Addr{}, remote, gwMain)
	// App uid range with a mark nothing else matches: 20000 -> table 1003, which is empty, then 32000.
	wantErr(t, st, stack.RouteKey{Sock: sockWith(0x1, 10123)}, 0, remote, &tcpip.ErrNetworkUnreachable{})
}

func TestPolicyLookupAllocs(t *testing.T) {
	def := newStack(t)
	pol := newNetdStack(t)
	key := stack.RouteKey{Sock: sockWith(0, 10123)}
	run := func(st *stack.Stack) float64 {
		return testing.AllocsPerRun(200, func() {
			r, err := st.FindRouteWithKey(key, 0, netip.Addr{}, remote, v4, false)
			if err != nil {
				t.Fatal(err)
			}
			r.Release()
		})
	}
	d, p := run(def), run(pol)
	if p > d {
		t.Errorf("policy lookup allocates %v per run, default path %v: the policy path must add none", p, d)
	}
}

// BenchmarkFindRoutePolicy measures a lookup that matches netd's rule 31000.
func BenchmarkFindRoutePolicy(b *testing.B) {
	st := newNetdStack(b)
	key := stack.RouteKey{Sock: sockWith(0, 10123)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, err := st.FindRouteWithKey(key, 0, netip.Addr{}, remote, v4, false)
		if err != nil {
			b.Fatal(err)
		}
		r.Release()
	}
}

// BenchmarkFindRouteDefault is the same lookup without rules, for comparison.
func BenchmarkFindRouteDefault(b *testing.B) {
	st := newStack(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, err := st.FindRoute(0, netip.Addr{}, remote, v4, false)
		if err != nil {
			b.Fatal(err)
		}
		r.Release()
	}
}

// Linux: an unreachable route gives EHOSTUNREACH, the unreachable rule action
// ENETUNREACH.
func TestUnreachableErrnos(t *testing.T) {
	st := newStack(t)
	st.AddRoute(tcpip.Route{Destination: netip.MustParsePrefix("8.8.8.0/24"), Table: 100, Type: tcpip.RouteUnreachable})
	addRules(t, st, toTable(50, 100))
	wantErr(t, st, stack.RouteKey{}, 0, remote, &tcpip.ErrHostUnreachable{})
	setRules(t, st, rule(50, stack.RuleUnreachable))
	wantErr(t, st, stack.RouteKey{}, 0, remote, &tcpip.ErrNetworkUnreachable{})
}

// ip_route_output_key_hash_rcu: with an oif, a failed IPv4 lookup assumes the
// destination on-link through the device. IPv6 has no fallback.
func TestOnLinkFallback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, *stack.Stack)
	}{
		{"no rule matched", func(t *testing.T, st *stack.Stack) { setRules(t, st, toTable(50, 7)) }},
		{"rule unreachable", func(t *testing.T, st *stack.Stack) { setRules(t, st, rule(50, stack.RuleUnreachable)) }},
		{"rule prohibit", func(t *testing.T, st *stack.Stack) { setRules(t, st, rule(50, stack.RuleProhibit)) }},
		{"rule blackhole", func(t *testing.T, st *stack.Stack) { setRules(t, st, rule(50, stack.RuleBlackhole)) }},
		{"route unreachable", func(t *testing.T, st *stack.Stack) {
			st.AddRoute(tcpip.Route{Destination: anyPrefix, Table: 100, Type: tcpip.RouteUnreachable})
			setRules(t, st, toTable(50, 100))
		}},
		{"route prohibit", func(t *testing.T, st *stack.Stack) {
			st.AddRoute(tcpip.Route{Destination: anyPrefix, Table: 100, Type: tcpip.RouteProhibit})
			setRules(t, st, toTable(50, 100))
		}},
		{"route blackhole", func(t *testing.T, st *stack.Stack) {
			st.AddRoute(tcpip.Route{Destination: anyPrefix, Table: 100, Type: tcpip.RouteBlackhole})
			setRules(t, st, toTable(50, 100))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newStack(t)
			tc.setup(t, st)
			if _, _, err := lookup(st, stack.RouteKey{}, 0, netip.Addr{}, remote); err == nil {
				t.Errorf("unbound lookup succeeded")
			}
			gw, nic, err := lookup(st, stack.RouteKey{Sock: sockWith(0, 0)}, nicWlan0, netip.Addr{}, remote)
			if err != nil || nic != nicWlan0 || gw.IsValid() && gw != remote {
				t.Errorf("bound to wlan0: gw %s nic %d err %v, want an on-link route through wlan0", gw, nic, err)
			}
		})
	}
	t.Run("IPv6 has none", func(t *testing.T) {
		st := newStack(t)
		err := st.UpdateRouteRules(v6, func([]stack.RouteRule) ([]stack.RouteRule, tcpip.Error) {
			return []stack.RouteRule{rule(50, stack.RuleUnreachable)}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		_, nerr := st.FindRouteWithKey(stack.RouteKey{}, nicWlan0, netip.Addr{}, netip.MustParseAddr("2001:db8::1"), v6, false)
		if _, ok := nerr.(*tcpip.ErrNetworkUnreachable); !ok {
			t.Errorf("v6 error = %v, want ErrNetworkUnreachable", nerr)
		}
	})
}

// fib4_rule_action: an unknown action fails the lookup with EINVAL when the
// rule matches.
func TestUnknownRuleAction(t *testing.T) {
	st := newStack(t)
	st.AddRoute(defaultVia(100, gwA, nicEth0, 0))
	bad := rule(50, stack.RuleAction(77))
	bad.Mark, bad.MarkMask = 5, 0xff
	addRules(t, st, bad, toTable(60, 100))
	wantErr(t, st, stack.RouteKey{Sock: sockWith(5, 0)}, 0, remote, &tcpip.ErrInvalidOptionValue{})
	wantGW(t, st, stack.RouteKey{Sock: sockWith(6, 0)}, 0, netip.Addr{}, remote, gwA)
}

// netd deletes a rule by echoing its dump, protocol included: the default rules
// carry RTPROT_KERNEL in the stack.
func TestDefaultRulesProtocol(t *testing.T) {
	for _, proto := range []tcpip.NetworkProtocolNumber{v4, v6} {
		for _, r := range stack.DefaultRouteRules(proto) {
			if r.Protocol != 2 || r.SuppressPrefixlen != -1 {
				t.Errorf("default rule %d: protocol %d suppress %d, want 2 and -1", r.Priority, r.Protocol, r.SuppressPrefixlen)
			}
		}
	}
}

// The mark of a forwarded packet (no socket) is RouteKey.Mark; a socket's own
// mark wins.
func TestKeyMark(t *testing.T) {
	st := newStack(t)
	st.AddRoute(defaultVia(100, gwA, nicEth0, 0))
	m := toTable(50, 100)
	m.Mark, m.MarkMask = 0x64, 0xffff
	addRules(t, st, m)
	wantGW(t, st, stack.RouteKey{Mark: 0x64}, 0, netip.Addr{}, remote, gwA)
	wantGW(t, st, stack.RouteKey{Mark: 0x65}, 0, netip.Addr{}, remote, gwMain)
	wantGW(t, st, stack.RouteKey{Mark: 0x64, Sock: sockWith(0x65, 0)}, 0, netip.Addr{}, remote, gwMain)
	wantGW(t, st, stack.RouteKey{Mark: 0x65, Sock: sockWith(0x64, 0)}, 0, netip.Addr{}, remote, gwA)
}

// RouteKey.Table reports the table that answered.
func TestKeyTable(t *testing.T) {
	st := newStack(t)
	st.AddRoute(defaultVia(100, gwA, nicEth0, 0))
	m := toTable(50, 100)
	m.Mark, m.MarkMask = 0x64, 0xffff
	addRules(t, st, m)
	for _, tc := range []struct {
		mark, want uint32
	}{{0x64, 100}, {0, 0}} {
		table := uint32(999)
		r, err := st.FindRouteWithKey(stack.RouteKey{Mark: tc.mark, Table: &table}, 0, netip.Addr{}, remote, v4, false)
		if err != nil {
			t.Fatal(err)
		}
		r.Release()
		if table != tc.want {
			t.Errorf("mark %#x: table %d, want %d", tc.mark, table, tc.want)
		}
	}
}

// The on-link assumption for a bound output device does not depend on rules.
func TestOnLinkWithoutRules(t *testing.T) {
	st := newStack(t)
	st.RemoveRoutes(func(r tcpip.Route) bool { return r.Table == 0 })
	if st.PolicyRoutingActive() {
		t.Fatal("policy routing active without rules")
	}
	if _, _, err := lookup(st, stack.RouteKey{}, 0, netip.Addr{}, remote); err == nil {
		t.Errorf("unbound lookup succeeded without any route")
	}
	gw, nic, err := lookup(st, stack.RouteKey{Sock: sockWith(0, 0)}, nicWlan0, netip.Addr{}, remote)
	if err != nil || nic != nicWlan0 || gw.IsValid() {
		t.Errorf("bound to wlan0: gw %s nic %d err %v, want an on-link route through wlan0", gw, nic, err)
	}
}

// fib4_rule_suppress: a route of the rule's table with a prefix length <= the
// value is rejected and the walk goes on.
func TestSuppressPrefixlen(t *testing.T) {
	st := newStack(t)
	st.AddRoute(tcpip.Route{Destination: netip.MustParsePrefix("10.0.0.0/24"), NIC: nicEth0})
	st.AddRoute(defaultVia(100, gwA, nicEth0, 0))
	sup := toTable(50, 0)
	sup.SuppressPrefixlen = 0
	addRules(t, st, sup, toTable(60, 100))
	// Main's default route (/0) is suppressed, table 100 answers.
	wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwA)
	// The connected /24 is longer than the value and stays.
	onLink := netip.MustParseAddr("10.0.0.77")
	wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, onLink, netip.Addr{})
	sup.SuppressPrefixlen = 24
	setRules(t, st, stack.DefaultRouteRules(v4)[0], sup, toTable(60, 100), stack.DefaultRouteRules(v4)[1])
	// Now the /24 is suppressed as well, and table 100's default answers.
	wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, onLink, gwA)
	// A table other than the one the rule names is not suppressed.
	sup.SuppressPrefixlen = -1
	setRules(t, st, sup, toTable(60, 100))
	wantGW(t, st, stack.RouteKey{}, 0, netip.Addr{}, remote, gwMain)
}

// Policy routing stays on while any non-unicast route is left in main.
func TestMainNonUnicastCount(t *testing.T) {
	st := newStack(t)
	a := tcpip.Route{Destination: netip.MustParsePrefix("192.0.2.0/24"), Type: tcpip.RouteUnreachable}
	b := tcpip.Route{Destination: netip.MustParsePrefix("198.51.100.0/24"), Type: tcpip.RouteBlackhole}
	st.AddRoute(a)
	st.AddRoute(b)
	st.RemoveRoutes(func(r tcpip.Route) bool { return r.Destination == a.Destination })
	if !st.PolicyRoutingActive() {
		t.Error("inactive with a blackhole route left")
	}
	st.ReplaceRoute(tcpip.Route{Destination: b.Destination})
	if st.PolicyRoutingActive() {
		t.Error("active after the last non-unicast route was replaced")
	}
	st.AddRoute(a)
	st.SetRouteTable(nil)
	if st.PolicyRoutingActive() {
		t.Error("active after SetRouteTable cleared main")
	}
}

// An id that is not the flow's oif (a socket bound to a local address, kernel
// replies) restricts the NIC but matches no oif rule and gets no on-link
// fallback.
func TestNoOIF(t *testing.T) {
	st := newStack(t)
	st.AddRoute(defaultVia(100, gwA, nicEth0, 0))
	oif := toTable(50, 100)
	oif.OIFName = "eth0"
	addRules(t, st, oif)
	sock := sockWith(0, 0)
	st.RemoveRoutes(func(r tcpip.Route) bool { return r.Table == 0 })

	wantGW(t, st, stack.RouteKey{Sock: sock}, nicEth0, netip.Addr{}, remote, gwA)
	wantErr(t, st, stack.RouteKey{Sock: sock, NoOIF: true}, nicEth0, remote, &tcpip.ErrNetworkUnreachable{})
	wantErr(t, st, stack.RouteKey{NoOIF: true}, nicEth0, remote, &tcpip.ErrNetworkUnreachable{})

	// Without a matching rule only an explicit device on a socket flow gets the
	// on-link assumption.
	setRules(t, st, toTable(50, 7))
	for _, tc := range []struct {
		name string
		key  stack.RouteKey
		ok   bool
	}{
		{"socket with device", stack.RouteKey{Sock: sock}, true},
		{"socket without oif", stack.RouteKey{Sock: sock, NoOIF: true}, false},
		{"kernel reply", stack.RouteKey{}, false},
	} {
		_, _, err := lookup(st, tc.key, nicWlan0, netip.Addr{}, remote)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want success %v", tc.name, err, tc.ok)
		}
	}
}
