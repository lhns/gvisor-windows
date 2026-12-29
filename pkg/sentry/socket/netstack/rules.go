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
	// The stack also applies the IPv4 on-link assumption for an output interface
	// (ip_route_output_key_hash_rcu) and reports the table that answered.
	var table uint32
	r, err := s.Stack.FindRouteWithKey(stack.RouteKey{Sock: &so, IIF: tcpip.NICID(q.IIF), Table: &table}, tcpip.NICID(q.OIF), src, dst, proto, false /* multicastLoop */)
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
		out.Table = tableFromStack(table)
	}
	return out, nil
}
