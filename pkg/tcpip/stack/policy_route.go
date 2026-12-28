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
	// SuppressPrefixlen is FRA_SUPPRESS_PREFIXLEN: after a to_tbl match, a
	// route whose prefix length is <= the value is rejected and the walk goes
	// on with the next rule. -1 means unset, so the zero value suppresses
	// default routes: build rules from DefaultRouteRules or set it to -1.
	SuppressPrefixlen int32
	// Protocol (FRA_PROTOCOL) and Flags (other frh flags) are stored for dumps
	// only; the stack ignores them.
	Protocol uint8
	Flags    uint32
}

// rtprotKernel is RTPROT_KERNEL: the default rules are created by the kernel,
// and netd deletes a rule by echoing its dump, protocol included.
const rtprotKernel = 2

// DefaultRouteRules returns the rules Linux starts every network namespace
// with: IPv4 has local (0), main (32766) and default (32767), IPv6 only local
// and main.
func DefaultRouteRules(proto tcpip.NetworkProtocolNumber) []RouteRule {
	local := RouteRule{Priority: 0, Action: RuleToTable, Table: RouteTableLocal, UIDEnd: ^uint32(0), SuppressPrefixlen: -1, Protocol: rtprotKernel}
	main := RouteRule{Priority: 32766, Action: RuleToTable, Table: 0, UIDEnd: ^uint32(0), SuppressPrefixlen: -1, Protocol: rtprotKernel}
	switch proto {
	case header.IPv4ProtocolNumber:
		def := RouteRule{Priority: 32767, Action: RuleToTable, Table: RouteTableDefault, UIDEnd: ^uint32(0), SuppressPrefixlen: -1, Protocol: rtprotKernel}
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
	// Mark is the fwmark when Sock is nil, e.g. of a forwarded packet (the
	// netfilter MARK target sets it). Rerouting after a mangle OUTPUT mark
	// change (ip_route_me_harder) is not done.
	Mark uint32
	// IIF is the input NIC of a forwarded packet; 0 means locally generated
	// (Linux's "iif lo").
	IIF tcpip.NICID
	// NoOIF says that FindRoute's id only restricts the NIC (netstack's strong
	// host model, e.g. a socket bound to a local address) and is not the
	// flow's oif. Linux's oif comes only from an explicit device
	// (SO_BINDTODEVICE, scope id, pktinfo). With NoOIF, rules match oif 0 and
	// the IPv4 on-link fallback does not run.
	NoOIF bool
	// Table, if set, receives the id of the table that answered a policy
	// lookup (0 is main), for RTM_F_LOOKUP_TABLE. It is written only on the
	// policy path.
	Table *uint32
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
	active := s.ruleSets[0] != nil || s.ruleSets[1] != nil || len(s.routeTables) > 0 || s.mainNonUnicast > 0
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

// defaultBoundRules are Linux's default rules, bound (they name no
// interfaces, so no NIC is needed).
var defaultBoundRules = [2][]boundRule{(*Stack)(nil).bindDefaultRules(0), (*Stack)(nil).bindDefaultRules(1)}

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

// PolicyRoutingActive reports whether FindRoute takes the policy path (see
// Stack.policy). It is for tests and diagnostics.
func (s *Stack) PolicyRoutingActive() bool {
	s.routeMu.RLock()
	defer s.routeMu.RUnlock()
	return s.policy != nil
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

// match reports whether the rule applies to the lookup (fib_rule_match plus
// the per-family match of fib4_rule_match/fib6_rule_match). TOS is not
// available in FindRoute and is treated as 0.
func (r *boundRule) match(iif, oif tcpip.NICID, mark, uid uint32, src, dst netip.Addr) bool {
	ok := true
	switch {
	case r.iifSet && (r.iif == 0 || r.iif != iif):
		ok = false
	case r.oifSet && (r.oif == 0 || r.oif != oif):
		ok = false
	case (mark^r.Mark)&r.MarkMask != 0:
		ok = false
	case uid < r.UIDStart || uid > r.UIDEnd:
		ok = false
	case r.Src.IsValid() && !r.Src.Contains(src):
		ok = false
	case r.Dst.IsValid() && !r.Dst.Contains(dst):
		ok = false
	case r.TOS&0x1e != 0:
		ok = false
	}
	return ok != r.Invert
}

// onLinkRouteRLocked is Linux's IPv4 on-link fallback, for FindRoute's failure
// tail. ip_route_output_key_hash_rcu (net/ipv4/route.c, 6.6): when the FIB
// lookup fails for any reason (no route, or a rule or route says unreachable,
// prohibit or blackhole) and the flow has an output device (SO_BINDTODEVICE,
// IP_PKTINFO), the destination is assumed on-link through that device: a
// unicast route without gateway and with the device's source address. IPv6 has
// no such fallback. Not inlined, to keep FindRoute's frame as it was.
//
// +checklocksread:s.mu
//
//go:noinline
func (s *Stack) onLinkRouteRLocked(id tcpip.NICID, localAddr, remoteAddr netip.Addr, netProto tcpip.NetworkProtocolNumber, multicastLoop bool) *Route {
	if id == 0 || netProto != header.IPv4ProtocolNumber {
		return nil
	}
	nic, ok := s.nics[id]
	if !ok || !nic.Enabled() {
		return nil
	}
	addressEndpoint := s.getAddressEP(nic, localAddr, remoteAddr, netip.Addr{}, netProto)
	if addressEndpoint == nil {
		return nil
	}
	return constructAndValidateRoute(netProto, addressEndpoint, nic, nic, netip.Addr{}, localAddr, remoteAddr, s.handleLocal, multicastLoop, 0)
}

// policyRoute is FindRoute's entry into the policy lookup, called after
// FindRoute's table closure saw s.policy set. It takes routeMu itself and
// passes results through pointers, so FindRoute's closure and frame stay as
// they were for the default path (doing the lookup inside the closure grew
// both and cost the default path ~2% in route-bench). If the policy went
// away in between, the rule walk still runs on the default rules, which give
// the same answer as table main.
//
// +checklocksread:s.mu
//
//go:noinline
func (s *Stack) policyRoute(key *RouteKey, id tcpip.NICID, localAddr, remoteAddr netip.Addr, netProto tcpip.NetworkProtocolNumber, multicastLoop bool, chosen *tcpip.Route, err *tcpip.Error) *Route {
	s.routeMu.RLock()
	defer s.routeMu.RUnlock()
	var r *Route
	r, *chosen, *err = s.policyLookupRLocked(*key, id, localAddr, remoteAddr, netProto, multicastLoop)
	return r
}

// policyLookupRLocked is FindRoute's lookup when s.policy is set: the rule
// walk. It walks the family's rules in priority order (fib_rules_lookup); a
// to_tbl rule looks the destination up in its table and a miss or throw route
// continues with the next rule. It builds the route like FindRoute's table
// walk. If only a forwarding candidate was found, it is returned as chosen,
// for FindRoute to finish as it does for table main. Not inlined, so that the
// policy code stays out of FindRoute's frame.
//
// Known deviation: table local is not consulted for own addresses; those are
// answered by findLocalRouteRLocked before, and other destinations in
// loopback, multicast, broadcast and link-local space bypass policy routing.
//
// +checklocksread:s.mu
// +checklocksread:s.routeMu
//
//go:noinline
func (s *Stack) policyLookupRLocked(key RouteKey, id tcpip.NICID, localAddr, remoteAddr netip.Addr, netProto tcpip.NetworkProtocolNumber, multicastLoop bool) (r *Route, chosen tcpip.Route, err tcpip.Error) {
	fam, ok := ruleFamily(netProto)
	if !ok {
		return nil, tcpip.Route{}, &tcpip.ErrNetworkUnreachable{}
	}
	iif := key.IIF
	if iif == 0 && s.loopbackNIC != nil {
		iif = s.loopbackNIC.id
	}
	mark, uid := key.Mark, uint32(0)
	oif := id
	if key.NoOIF {
		oif = 0
	}
	if key.Sock != nil {
		mark, uid = key.Sock.GetMark(), key.Sock.GetUID()
	}
	src := localAddr
	if !src.IsValid() {
		src = netip.IPv6Unspecified()
		if fam == 0 {
			src = netip.IPv4Unspecified()
		}
	}
	dst := remoteAddr
	onlyGlobalAddresses := !header.IsV6LinkLocalUnicastAddress(localAddr)

	var chosenTable uint32
	// s.policy can have gone nil since FindRoute looked (policyRoute retakes
	// routeMu); the default rules then give table main's answer.
	rules := defaultBoundRules[fam]
	if s.policy != nil {
		rules = s.policy.bound[fam]
	}
	for i := 0; i < len(rules); i++ {
		rule := &rules[i]
		if !rule.match(iif, oif, mark, uid, src, dst) {
			continue
		}
		switch rule.Action {
		case RuleNop:
		case RuleGoto:
			j := i + 1
			for j < len(rules) && rules[j].Priority < rule.Goto {
				j++
			}
			// Like Linux, an unresolvable or backward goto acts as nop.
			if rule.Goto > rule.Priority && j < len(rules) {
				i = j - 1
			}
		case RuleBlackhole:
			return nil, tcpip.Route{}, &tcpip.ErrInvalidOptionValue{}
		case RuleUnreachable:
			return nil, tcpip.Route{}, &tcpip.ErrNetworkUnreachable{}
		case RuleProhibit:
			return nil, tcpip.Route{}, &tcpip.ErrPermissionDenied{}
		case RuleToTable:
			list := s.routeListLocked(rule.Table, false)
			if list == nil {
				continue
			}
			// chosen.NIC is nonzero once a candidate was recorded; Route.Equal would
			// allocate (netip.Prefix.Masked on an invalid prefix builds an error).
			hadChosen := chosen.NIC != 0
			r, err := s.lookupTableRLocked(list, id, localAddr, remoteAddr, netProto, multicastLoop, onlyGlobalAddresses, rule.SuppressPrefixlen, &chosen)
			if r != nil || err != nil {
				if err != nil {
					chosen = tcpip.Route{}
				} else if key.Table != nil {
					*key.Table = rule.Table
				}
				return r, chosen, err
			}
			if !hadChosen && chosen.NIC != 0 {
				chosenTable = rule.Table
			}
		default:
			// fib4_rule_action: an unknown action fails the lookup.
			return nil, tcpip.Route{}, &tcpip.ErrInvalidOptionValue{}
		}
	}
	if key.Table != nil {
		*key.Table = chosenTable
	}
	return nil, chosen, nil
}

// lookupTableRLocked is fib_table_lookup plus route construction. It returns
// (nil, nil) when the table has no usable route or a throw route matches.
//
// +checklocksread:s.mu
// +checklocksread:s.routeMu
func (s *Stack) lookupTableRLocked(list *tcpip.RouteList, id tcpip.NICID, localAddr, remoteAddr netip.Addr, netProto tcpip.NetworkProtocolNumber, multicastLoop, onlyGlobalAddresses bool, suppress int32, chosen *tcpip.Route) (*Route, tcpip.Error) {
	for route := list.Front(); route != nil; route = route.Next() {
		if remoteAddr.IsValid() && !route.Destination.Contains(remoteAddr) {
			continue
		}
		// Non-unicast routes have no NIC and match any oif.
		switch route.Type {
		case tcpip.RouteThrow:
			return nil, nil
		case tcpip.RouteUnreachable:
			// fib_props[RTN_UNREACHABLE] is EHOSTUNREACH; the rule action
			// unreachable is ENETUNREACH.
			return nil, &tcpip.ErrHostUnreachable{}
		case tcpip.RouteProhibit:
			return nil, &tcpip.ErrPermissionDenied{}
		case tcpip.RouteBlackhole:
			return nil, &tcpip.ErrInvalidOptionValue{}
		}

		// fib4_rule_suppress / fib6_rule_suppress: the best route is rejected
		// when its prefix is short enough, and the table is not searched for a
		// less specific one (prefix lengths only decrease along the list).
		if suppress >= 0 && route.Destination.Bits() <= int(suppress) {
			return nil, nil
		}

		nic, ok := s.nics[route.NIC]
		if !ok || !nic.Enabled() {
			continue
		}
		if id == 0 || id == route.NIC {
			if addressEndpoint := s.getAddressEP(nic, localAddr, remoteAddr, route.SourceHint, netProto); addressEndpoint != nil {
				if r := constructAndValidateRoute(netProto, addressEndpoint, nic, nic, route.Gateway, localAddr, remoteAddr, s.handleLocal, multicastLoop, route.MTU); r != nil {
					return r, nil
				}
			}
		}
		// Same forwarding fallback as FindRoute's main table walk.
		locallyGenerated := id != 0 || localAddr != netip.Addr{}
		if onlyGlobalAddresses && chosen.Equal(tcpip.Route{}) && isNICForwarding(nic, netProto) {
			if locallyGenerated {
				*chosen = *route
				continue
			}
			if r := s.findRouteWithLocalAddrFromAnyInterfaceRLocked(nic, localAddr, remoteAddr, route.SourceHint, route.Gateway, netProto, multicastLoop, route.MTU); r != nil {
				return r, nil
			}
		}
	}
	return nil, nil
}
