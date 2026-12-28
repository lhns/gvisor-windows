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

package stack

// Policy routing (ADR 0082). Follows Linux 6.6: net/core/fib_rules.c
// (fib_rules_lookup, fib_rule_match), net/ipv4/fib_rules.c, net/ipv6/fib6_rules.c
// (default rule sets, per-family match and action) and net/ipv4/fib_trie.c
// (fib_table_lookup: longest prefix, then metric; throw/unreachable/prohibit/
// blackhole routes end the table lookup).
//
// Cost: Stack.policy is nil while the rule lists are Linux's defaults and only
// table main holds unicast routes; FindRoute then runs its original code and
// pays one nil test. With a policy, a lookup is one rule walk (integer
// compares) plus table walks and allocates nothing besides the returned Route.

import (
	"net/netip"
	"slices"
	"sort"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// Routing table ids with a fixed meaning (rtnetlink RT_TABLE_*). Table main
// (254) is id 0, as in tcpip.Route.Table.
const (
	RouteTableDefault = 253
	RouteTableLocal   = 255
)

// RuleAction is the action of a RouteRule (FR_ACT_*).
type RuleAction uint8

// Rule actions.
const (
	// RuleToTable looks the destination up in RouteRule.Table.
	RuleToTable RuleAction = iota
	// RuleGoto continues at the first rule with priority >= RouteRule.Goto.
	RuleGoto
	// RuleNop does nothing; the next rule is tried.
	RuleNop
	// RuleBlackhole fails the lookup with ErrInvalidOptionValue (EINVAL).
	RuleBlackhole
	// RuleUnreachable fails the lookup with ErrNetworkUnreachable.
	RuleUnreachable
	// RuleProhibit fails the lookup with ErrPermissionDenied.
	RuleProhibit
)

// RouteRule is a FIB rule (struct fib_rule). A rule matches iff all of its
// set selectors match, XOR Invert.
//
// +stateify savable
type RouteRule struct {
	Priority uint32
	Action   RuleAction
	// Table is the RuleToTable target; 0 is table main, as Route.Table.
	Table uint32
	// Goto is the RuleGoto target priority.
	Goto uint32
	// Mark and MarkMask match iff (mark ^ Mark) & MarkMask == 0, so a zero
	// MarkMask matches every mark.
	Mark, MarkMask uint32
	// IIFName and OIFName select by interface name ("" = any). The stack
	// binds them to NIC IDs; a name that does not exist never matches.
	IIFName, OIFName string
	// UIDStart and UIDEnd are an inclusive range. The zero value is the range
	// 0-0 (root only), as in Linux; "any uid" is 0 to 0xffffffff.
	UIDStart, UIDEnd uint32
	// Src and Dst match the source (local) and destination address; an
	// invalid prefix matches any address.
	Src, Dst netip.Prefix
	TOS      uint8
	// Invert is FIB_RULE_INVERT.
	Invert bool
	// Protocol (FRA_PROTOCOL) and Flags (other frh flags) are stored for dumps
	// only; the stack ignores them.
	Protocol uint8
	Flags    uint32
}

// DefaultRouteRules returns the rules Linux starts every network namespace
// with: IPv4 has local (0), main (32766) and default (32767), IPv6 only local
// and main.
func DefaultRouteRules(proto tcpip.NetworkProtocolNumber) []RouteRule {
	local := RouteRule{Priority: 0, Action: RuleToTable, Table: RouteTableLocal, UIDEnd: ^uint32(0)}
	main := RouteRule{Priority: 32766, Action: RuleToTable, Table: 0, UIDEnd: ^uint32(0)}
	switch proto {
	case header.IPv4ProtocolNumber:
		def := RouteRule{Priority: 32767, Action: RuleToTable, Table: RouteTableDefault, UIDEnd: ^uint32(0)}
		return []RouteRule{local, main, def}
	case header.IPv6ProtocolNumber:
		return []RouteRule{local, main}
	}
	return nil
}

// RouteKey is the extra input of a policy routing lookup.
type RouteKey struct {
	// Sock supplies the mark (SO_MARK) and uid (sk_uid), read only on the
	// policy path. nil means mark 0 and uid 0.
	Sock *tcpip.SocketOptions
	// IIF is the input NIC of a forwarded packet; 0 means locally generated
	// (Linux's "iif lo").
	IIF tcpip.NICID
}

// boundRule is a RouteRule with its interface names resolved to NIC IDs.
type boundRule struct {
	RouteRule
	// iif and oif are 0 when the name is unset or does not exist; iifSet and
	// oifSet tell the two apart.
	iif, oif       tcpip.NICID
	iifSet, oifSet bool
}

// routePolicy is the state the policy lookup path reads.
type routePolicy struct {
	// bound holds the rules of IPv4 (0) and IPv6 (1).
	bound [2][]boundRule
}

func ruleFamily(proto tcpip.NetworkProtocolNumber) (int, bool) {
	switch proto {
	case header.IPv4ProtocolNumber:
		return 0, true
	case header.IPv6ProtocolNumber:
		return 1, true
	}
	return 0, false
}

var ruleFamilyProtos = [2]tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber, header.IPv6ProtocolNumber}

// RouteRules returns a copy of the rules of the given family: the stored list,
// or Linux's default set when none was installed.
func (s *Stack) RouteRules(proto tcpip.NetworkProtocolNumber) []RouteRule {
	fam, ok := ruleFamily(proto)
	if !ok {
		return nil
	}
	s.routeMu.RLock()
	defer s.routeMu.RUnlock()
	return s.rulesLocked(fam)
}

// +checklocksread:s.routeMu
func (s *Stack) rulesLocked(fam int) []RouteRule {
	if s.ruleSets[fam] == nil {
		return DefaultRouteRules(ruleFamilyProtos[fam])
	}
	return slices.Clone(s.ruleSets[fam])
}

// UpdateRouteRules runs f under the route write lock with a copy of the
// family's current rules and installs what f returns, which must be sorted by
// priority (stable for equal priorities). Netlink semantics (default priority,
// EEXIST, matching for DELRULE) live in the caller's f.
func (s *Stack) UpdateRouteRules(proto tcpip.NetworkProtocolNumber, f func([]RouteRule) ([]RouteRule, tcpip.Error)) tcpip.Error {
	fam, ok := ruleFamily(proto)
	if !ok {
		return &tcpip.ErrUnknownProtocol{}
	}
	// s.mu first (lock order) because binding names reads the NICs.
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.routeMu.Lock()
	defer s.routeMu.Unlock()

	out, err := f(s.rulesLocked(fam))
	if err != nil {
		return err
	}
	if !sort.SliceIsSorted(out, func(i, j int) bool { return out[i].Priority < out[j].Priority }) {
		return &tcpip.ErrInvalidOptionValue{}
	}
	if slices.Equal(out, DefaultRouteRules(proto)) {
		s.ruleSets[fam] = nil
	} else {
		s.ruleSets[fam] = slices.Clone(out)
	}
	s.bindRulesLocked()
	s.recomputePolicyLocked()
	return nil
}

// bindRulesLocked resolves the interface names of the stored rules to NIC IDs.
// It runs when rules change and on NIC create/remove/rename, never per lookup.
//
// +checklocks:s.routeMu
// +checklocksread:s.mu
func (s *Stack) bindRulesLocked() {
	for fam := range s.policyData.bound {
		rules := s.ruleSets[fam]
		if rules == nil {
			rules = DefaultRouteRules(ruleFamilyProtos[fam])
		}
		bound := make([]boundRule, len(rules))
		for i := range rules {
			b := &bound[i]
			b.RouteRule = rules[i]
			if name := rules[i].IIFName; name != "" {
				b.iifSet = true
				b.iif = s.nicIDByNameLocked(name)
			}
			if name := rules[i].OIFName; name != "" {
				b.oifSet = true
				b.oif = s.nicIDByNameLocked(name)
			}
		}
		s.policyData.bound[fam] = bound
	}
}

// +checklocksread:s.mu
func (s *Stack) nicIDByNameLocked(name string) tcpip.NICID {
	for id, n := range s.nics {
		if n.Name() == name {
			return id
		}
	}
	return 0
}

// nicsChangedLocked re-binds rule interface names after a NIC was created,
// removed or renamed. Without non-default rules there is nothing to bind.
//
// +checklocks:s.mu
func (s *Stack) nicsChangedLocked() {
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	if s.ruleSets[0] != nil || s.ruleSets[1] != nil {
		s.bindRulesLocked()
	}
}

// recomputePolicyLocked sets s.policy: non-nil iff a rule list differs from
// Linux's default, a non-main table holds a route, or table main holds a
// non-unicast route.
//
// +checklocks:s.routeMu
func (s *Stack) recomputePolicyLocked() {
	active := s.ruleSets[0] != nil || s.ruleSets[1] != nil || len(s.routeTables) > 0
	if !active {
		for r := s.routeTable.Front(); r != nil; r = r.Next() {
			if r.Type != tcpip.RouteUnicast {
				active = true
				break
			}
		}
	}
	if !active {
		s.policy = nil
		return
	}
	if s.policyData.bound[0] == nil {
		// Default rules have no interface names, so no NICs are needed.
		for fam := range s.policyData.bound {
			s.policyData.bound[fam] = s.bindDefaultRules(fam)
		}
	}
	s.policy = &s.policyData
}

func (s *Stack) bindDefaultRules(fam int) []boundRule {
	rules := DefaultRouteRules(ruleFamilyProtos[fam])
	bound := make([]boundRule, len(rules))
	for i := range rules {
		bound[i].RouteRule = rules[i]
	}
	return bound
}

// routeListLocked returns the list of table id, or nil if a non-main table
// does not exist (create makes it).
//
// +checklocks:s.routeMu
func (s *Stack) routeListLocked(table uint32, create bool) *tcpip.RouteList {
	if table == 0 {
		return &s.routeTable
	}
	l := s.routeTables[table]
	if l == nil && create {
		if s.routeTables == nil {
			s.routeTables = make(map[uint32]*tcpip.RouteList)
		}
		l = &tcpip.RouteList{}
		s.routeTables[table] = l
	}
	return l
}

// tableIDsLocked returns the ids of all tables: main (0) first, then the
// others ascending.
//
// +checklocksread:s.routeMu
func (s *Stack) tableIDsLocked() []uint32 {
	ids := make([]uint32, 1, 1+len(s.routeTables))
	for id := range s.routeTables {
		ids = append(ids, id)
	}
	slices.Sort(ids[1:])
	return ids
}

// GetAllRoutes returns the routes of every table: main first, then the others
// by ascending id, each in lookup order.
func (s *Stack) GetAllRoutes() []tcpip.Route {
	s.routeMu.RLock()
	defer s.routeMu.RUnlock()
	routes := make([]tcpip.Route, 0)
	for _, id := range s.tableIDsLocked() {
		l := s.routeListLocked(id, false)
		for r := l.Front(); r != nil; r = r.Next() {
			routes = append(routes, *r)
		}
	}
	return routes
}
