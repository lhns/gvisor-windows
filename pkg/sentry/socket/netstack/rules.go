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

package netstack

// FIB rules and route lookups for netlink (ADR 0082), the inet.PolicyRouter
// side of Stack. The rule list lives in the tcpip stack; the netlink semantics
// are in pkg/sentry/socket/netlink/route/rule.go. RTM_GETROUTE follows
// net/ipv4/route.c:inet_rtm_getroute and rt_fill_info (Linux 6.6).

import (
	"net/netip"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

var _ inet.PolicyRouter = (*Stack)(nil)

func familyProto(family uint8) (tcpip.NetworkProtocolNumber, bool) {
	switch family {
	case linux.AF_INET:
		return header.IPv4ProtocolNumber, true
	case linux.AF_INET6:
		return header.IPv6ProtocolNumber, true
	}
	return 0, false
}

// RouteRules implements inet.PolicyRouter.RouteRules.
func (s *Stack) RouteRules(family uint8) []stack.RouteRule {
	proto, ok := familyProto(family)
	if !ok {
		return nil
	}
	return s.Stack.RouteRules(proto)
}

// UpdateRouteRules implements inet.PolicyRouter.UpdateRouteRules.
func (s *Stack) UpdateRouteRules(family uint8, f func([]stack.RouteRule) ([]stack.RouteRule, *syserr.Error)) *syserr.Error {
	proto, ok := familyProto(family)
	if !ok {
		return syserr.ErrAddressFamilyNotSupported
	}
	var ferr *syserr.Error
	err := s.Stack.UpdateRouteRules(proto, func(rules []stack.RouteRule) ([]stack.RouteRule, tcpip.Error) {
		out, e := f(rules)
		if e != nil {
			ferr = e
			return nil, &tcpip.ErrInvalidOptionValue{}
		}
		return out, nil
	})
	if ferr != nil {
		return ferr
	}
	return syserr.TranslateNetstackError(err)
}

// LookupRoute implements inet.PolicyRouter.LookupRoute.
func (s *Stack) LookupRoute(q inet.RouteQuery) (inet.Route, *syserr.Error) {
	proto, ok := familyProto(q.Family)
	if !ok {
		return inet.Route{}, syserr.ErrNotSupported
	}
	dst, ok := netip.AddrFromSlice(q.Dst)
	if !ok {
		return inet.Route{}, syserr.ErrInvalidArgument
	}
	src, _ := netip.AddrFromSlice(q.Src)

	var so tcpip.SocketOptions
	so.SetMark(q.Mark)
	so.SetUID(q.UID)
	out := inet.Route{
		Family:  q.Family,
		DstLen:  uint8(dst.BitLen()),
		DstAddr: q.Dst,
		Table:   linux.RT_TABLE_MAIN,
		Scope:   linux.RT_SCOPE_UNIVERSE,
		Type:    linux.RTN_UNICAST,
		Flags:   linux.RTM_F_CLONED,
	}
	r, err := s.Stack.FindRouteWithKey(stack.RouteKey{Sock: &so, IIF: tcpip.NICID(q.IIF)}, tcpip.NICID(q.OIF), src, dst, proto, false /* multicastLoop */)
	if _, ok := err.(*tcpip.ErrNetworkUnreachable); ok && q.OIF != 0 {
		// ip_route_output_key_hash_rcu: with an output interface and nothing
		// in the tables, "assume that the destination is on link".
		if ni, ok := s.Stack.SingleNICInfo(tcpip.NICID(q.OIF)); ok {
			out.OutputInterface = q.OIF
			if src.IsValid() {
				out.PrefSrc = src.AsSlice()
			} else {
				for _, pa := range ni.ProtocolAddresses {
					if pa.AddressWithPrefix.Addr().BitLen() == dst.BitLen() {
						out.PrefSrc = pa.AddressWithPrefix.Addr().AsSlice()
						break
					}
				}
			}
			return out, nil
		}
	}
	if err != nil {
		return inet.Route{}, syserr.TranslateNetstackError(err)
	}
	defer r.Release()
	out.OutputInterface = int32(r.OutgoingNIC())
	out.PrefSrc = r.LocalAddress().AsSlice()
	out.GatewayAddr = r.NextHop().AsSlice()
	if s.isLocalAddress(dst) {
		out.Type, out.Scope = linux.RTN_LOCAL, linux.RT_SCOPE_HOST
		if q.LookupTable {
			out.Table = linux.RT_TABLE_LOCAL
		}
		return out, nil
	}
	// The reply names table main unless the request asks for the table that
	// matched (inet_rtm_getroute: table_id is set only with RTM_F_LOOKUP_TABLE).
	if q.LookupTable {
		out.Table = tableFromStack(s.matchedTable(proto, q, dst, src))
	}
	return out, nil
}

// matchedTable is the table the rules select for q, which FindRouteWithKey
// has just resolved: the stack does not report it, so this follows its rule
// walk (fib_rules_lookup) once more over the same rules and routes.
func (s *Stack) matchedTable(proto tcpip.NetworkProtocolNumber, q inet.RouteQuery, dst, src netip.Addr) uint32 {
	nics := s.Stack.NICInfo()
	nicByName := make(map[string]tcpip.NICID, len(nics))
	var lo tcpip.NICID
	for id, ni := range nics {
		nicByName[ni.Name] = id
		if ni.Flags.Loopback && (lo == 0 || id < lo) {
			lo = id
		}
	}
	iif, oif := tcpip.NICID(q.IIF), tcpip.NICID(q.OIF)
	if iif == 0 {
		iif = lo
	}
	if !src.IsValid() {
		src = netip.IPv6Unspecified()
		if dst.Is4() {
			src = netip.IPv4Unspecified()
		}
	}
	rules := s.Stack.RouteRules(proto)
	routes := s.Stack.GetAllRoutes()
	for i := 0; i < len(rules); i++ {
		r := &rules[i]
		ok := true
		switch {
		case r.IIFName != "" && (nicByName[r.IIFName] == 0 || nicByName[r.IIFName] != iif):
			ok = false
		case r.OIFName != "" && (nicByName[r.OIFName] == 0 || nicByName[r.OIFName] != oif):
			ok = false
		case (q.Mark^r.Mark)&r.MarkMask != 0:
			ok = false
		case q.UID < r.UIDStart || q.UID > r.UIDEnd:
			ok = false
		case r.Src.IsValid() && !r.Src.Contains(src):
			ok = false
		case r.Dst.IsValid() && !r.Dst.Contains(dst):
			ok = false
		case r.TOS&0x1e != 0:
			ok = false
		}
		if ok == r.Invert {
			continue
		}
		switch r.Action {
		case stack.RuleGoto:
			j := i + 1
			for j < len(rules) && rules[j].Priority < r.Goto {
				j++
			}
			if r.Goto > r.Priority && j < len(rules) {
				i = j - 1
			}
		case stack.RuleToTable:
			for _, rt := range routes {
				if rt.Table != r.Table || !rt.Destination.Contains(dst) {
					continue
				}
				if rt.Type == tcpip.RouteThrow {
					break
				}
				if rt.Type != tcpip.RouteUnicast || oif == 0 || rt.NIC == oif {
					return r.Table
				}
			}
		}
	}
	return 0
}
