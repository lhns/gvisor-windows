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

// Route netlink (ADR 0082). Follows Linux 6.6: net/ipv4/fib_frontend.c
// (rtm_to_fib_config, inet_rtm_newroute, inet_rtm_delroute), fib_semantics.c
// (fib_create_info, fib_check_nh_v4_gw), fib_trie.c (fib_table_insert,
// fib_table_delete, fib_table_dump), net/ipv6/route.c (ip6_route_info_create,
// ip6_route_del) and ip6_fib.c (fib6_add_rt2node).
//
// Routes of all tables live in the tcpip stack (Route.Table). Route requests
// are serialized by routeOpMu (a rough rtnl_mutex for routes), so the
// check-then-modify sequences below are atomic against each other.

import (
	"bytes"
	"cmp"
	"maps"
	"net/netip"
	"slices"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Linux's default IPv6 route metrics (include/net/ip6_route.h).
const (
	ip6RtPrioUser     = 1024
	ip6RtPrioAddrconf = 256
)

// tableToStack maps an RT_TABLE_* id to the stack's table id (0 is main).
func tableToStack(id uint32) uint32 {
	if id == linux.RT_TABLE_UNSPEC || id == linux.RT_TABLE_MAIN {
		return 0
	}
	return id
}

// tableFromStack is the inverse of tableToStack.
func tableFromStack(id uint32) uint32 {
	if id == 0 {
		return linux.RT_TABLE_MAIN
	}
	return id
}

func routeTypeToStack(t uint8) (tcpip.RouteType, bool) {
	switch t {
	case linux.RTN_UNICAST:
		return tcpip.RouteUnicast, true
	case linux.RTN_THROW:
		return tcpip.RouteThrow, true
	case linux.RTN_UNREACHABLE:
		return tcpip.RouteUnreachable, true
	case linux.RTN_PROHIBIT:
		return tcpip.RouteProhibit, true
	case linux.RTN_BLACKHOLE:
		return tcpip.RouteBlackhole, true
	}
	return 0, false
}

func routeTypeFromStack(t tcpip.RouteType) uint8 {
	switch t {
	case tcpip.RouteThrow:
		return linux.RTN_THROW
	case tcpip.RouteUnreachable:
		return linux.RTN_UNREACHABLE
	case tcpip.RouteProhibit:
		return linux.RTN_PROHIBIT
	case tcpip.RouteBlackhole:
		return linux.RTN_BLACKHOLE
	}
	return linux.RTN_UNICAST
}

// RouteTable implements inet.Stack.RouteTable: the routes of table main.
func (s *Stack) RouteTable() []inet.Route {
	var routeTable []inet.Route

	for _, rt := range s.Stack.GetRouteTable() {
		if r, ok := s.inetRoute(rt); ok {
			routeTable = append(routeTable, r)
		}
	}

	// netstack keeps routes in longest-prefix-first lookup order, but
	// userspace (e.g. `ip route | awk`) relies on the order in which Linux
	// dumps its FIB. The sort is stable to preserve the relative order of
	// routes to the same destination.
	slices.SortStableFunc(routeTable, compareRouteDumpOrder)
	return routeTable
}

// inetRoute is makeInetRoute plus the preferred source of kernel connected
// routes, which is derived from the interface's addresses.
func (s *Stack) inetRoute(rt tcpip.Route) (inet.Route, bool) {
	r, ok := makeInetRoute(rt)
	if !ok {
		return r, false
	}
	if len(r.PrefSrc) == 0 && rt.NIC != 0 {
		if info, ok := s.Stack.SingleNICInfo(rt.NIC); ok {
			if a := kernelPrefSrc(rt, info); a.IsValid() {
				r.PrefSrc = a.AsSlice()
			}
		}
	}
	return r, true
}

// kernelPrefSrc is the RTA_PREFSRC of the connected route the kernel adds for
// an IPv4 address (fib_magic sets fc_prefsrc to the address): the address of
// nic that rt is the prefix route of.
func kernelPrefSrc(rt tcpip.Route, nic *stack.NICInfo) netip.Addr {
	if rt.Protocol != linux.RTPROT_KERNEL || rt.Type != tcpip.RouteUnicast || rt.Gateway.IsValid() ||
		!rt.Destination.Addr().Is4() || nic.Flags.Loopback {
		return netip.Addr{}
	}
	for _, pa := range nic.ProtocolAddresses {
		p := pa.AddressWithPrefix
		if p.Addr().Is4() && p.Bits() == rt.Destination.Bits() && p.Masked() == rt.Destination {
			return p.Addr()
		}
	}
	return netip.Addr{}
}

// makeInetRoute converts a netstack route to the form reported by RTM_GETROUTE.
func makeInetRoute(rt tcpip.Route) (inet.Route, bool) {
	var family uint8
	switch rt.Destination.Addr().BitLen() {
	case header.IPv4AddressSizeBits:
		family = linux.AF_INET
	case header.IPv6AddressSizeBits:
		family = linux.AF_INET6
	default:
		log.Warningf("Unknown network protocol in route %+v", rt)
		return inet.Route{}, false
	}

	dstAddr := rt.Destination.Addr()
	scope := rt.Scope
	if family == linux.AF_INET6 {
		// rt6_fill_node always reports RT_SCOPE_UNIVERSE.
		scope = linux.RT_SCOPE_UNIVERSE
	}
	r := inet.Route{
		Family: family,
		DstLen: uint8(rt.Destination.Bits()), // The CIDR prefix for the destination.

		Table:    tableFromStack(rt.Table),
		Protocol: rt.Protocol,
		Scope:    scope,
		Type:     routeTypeFromStack(rt.Type),
		Metric:   rt.Metric,

		DstAddr:         dstAddr.AsSlice(),
		OutputInterface: int32(rt.NIC),
		GatewayAddr:     rt.Gateway.AsSlice(),
	}
	if rt.SourceHint.IsValid() {
		r.PrefSrc = rt.SourceHint.AsSlice()
	}
	return r, true
}

// compareRouteDumpOrder orders routes as Linux dumps them:
//   - IPv4 before IPv6 (net/core/rtnetlink.c:rtnl_dump_all).
//   - IPv4 routes by ascending destination, longer prefixes first for equal
//     destinations (net/ipv4/fib_trie.c:fib_table_dump).
//   - IPv6 routes in fib6 tree post-order, so a route precedes any route
//     whose prefix contains it (net/ipv6/ip6_fib.c:fib6_walk_continue).
func compareRouteDumpOrder(a, b inet.Route) int {
	if a.Family != b.Family {
		return cmp.Compare(a.Family, b.Family)
	}
	bits := header.IPv4AddressSizeBits
	if a.Family == linux.AF_INET6 {
		bits = int(min(a.DstLen, b.DstLen))
	}
	if c := comparePrefix(a.DstAddr, b.DstAddr, bits); c != 0 {
		return c
	}
	return cmp.Compare(b.DstLen, a.DstLen)
}

// comparePrefix compares the leading bits of a and b.
func comparePrefix(a, b []byte, bits int) int {
	n := bits / 8
	if c := bytes.Compare(a[:n], b[:n]); c != 0 {
		return c
	}
	if rem := bits % 8; rem != 0 {
		mask := byte(0xff) << (8 - rem)
		return cmp.Compare(a[n]&mask, b[n]&mask)
	}
	return 0
}

// AllRoutes implements inet.PolicyRouter.AllRoutes.
//
// Tables come out in the order of Linux's FIB table hash (id & 255, then id:
// fib_table_dump and fib6_dump_table walk the hash buckets), each in dump
// order. Table local is synthesized from the interface addresses like
// fib_add_ifaddr (IPv4) and addrconf (IPv6) add it; the routes of the
// loopback NIC that netstack keeps in table main as stand-ins for it are left
// out.
func (s *Stack) AllRoutes() []inet.Route {
	nics := s.Stack.NICInfo()
	type nicPrefix struct {
		nic tcpip.NICID
		p   netip.Prefix
	}
	loPrefixes := make(map[nicPrefix]bool)
	for id, ni := range nics {
		if !ni.Flags.Loopback {
			continue
		}
		for _, pa := range ni.ProtocolAddresses {
			loPrefixes[nicPrefix{id, pa.AddressWithPrefix.Masked()}] = true
		}
	}

	type tableKey struct {
		family uint8
		id     uint32
	}
	tables := make(map[tableKey][]inet.Route)
	add := func(r inet.Route) {
		k := tableKey{r.Family, r.Table}
		tables[k] = append(tables[k], r)
	}
	for _, rt := range s.Stack.GetAllRoutes() {
		if rt.Table == 0 && loPrefixes[nicPrefix{rt.NIC, rt.Destination}] {
			continue
		}
		if r, ok := s.inetRoute(rt); ok {
			add(r)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(nics)) {
		for _, r := range localTableRoutes(id, nics[id]) {
			add(r)
		}
	}

	keys := slices.Collect(maps.Keys(tables))
	slices.SortFunc(keys, func(a, b tableKey) int {
		return cmp.Or(cmp.Compare(a.family, b.family), cmp.Compare(a.id&0xff, b.id&0xff), cmp.Compare(a.id, b.id))
	})
	var out []inet.Route
	for _, k := range keys {
		t := tables[k]
		slices.SortStableFunc(t, compareRouteDumpOrder)
		out = append(out, t...)
	}
	return out
}

// localTableRoutes returns the entries of table local that Linux derives from
// the addresses of NIC id: fib_add_ifaddr for IPv4 (local address, the
// loopback prefix, broadcast addresses) and addrconf for IPv6 (local address,
// ff00::/8 per non-loopback device). Nothing is added for a NIC that is down.
func localTableRoutes(id tcpip.NICID, ni stack.NICInfo) []inet.Route {
	if !ni.Flags.Up {
		return nil
	}
	var out []inet.Route
	kernel := func(r inet.Route) inet.Route {
		r.Table = linux.RT_TABLE_LOCAL
		r.Protocol = linux.RTPROT_KERNEL
		r.OutputInterface = int32(id)
		return r
	}
	var seenPrefixes []netip.Prefix
	hasV6 := false
	for _, pa := range ni.ProtocolAddresses {
		p := pa.AddressWithPrefix
		a := p.Addr()
		if a.Is4() {
			ab := a.As4()
			local := kernel(inet.Route{Family: linux.AF_INET, DstLen: 32, DstAddr: ab[:], Scope: linux.RT_SCOPE_HOST, Type: linux.RTN_LOCAL, PrefSrc: ab[:]})
			out = append(out, local)

			prefix := p.Masked()
			secondary := slices.Contains(seenPrefixes, prefix)
			seenPrefixes = append(seenPrefixes, prefix)
			// A secondary address (same subnet as an earlier one) gets only its
			// local entry. The zero network gets none either.
			secondary = secondary || prefix.Addr().As4()[0] == 0
			if secondary || (prefix.Addr() == a && p.Bits() == 32) {
				continue
			}
			pb := prefix.Addr().As4()
			if ni.Flags.Loopback {
				out = append(out, kernel(inet.Route{Family: linux.AF_INET, DstLen: uint8(p.Bits()), DstAddr: pb[:], Scope: linux.RT_SCOPE_HOST, Type: linux.RTN_LOCAL, PrefSrc: ab[:]}))
			}
			if p.Bits() < 31 {
				brd := pb
				host := ^uint32(0) >> p.Bits()
				for i := range brd {
					brd[i] |= byte(host >> (8 * (3 - i)))
				}
				// Only the subnet's broadcast address: Linux 6.6 does not add one
				// for the network address.
				out = append(out, kernel(inet.Route{Family: linux.AF_INET, DstLen: 32, DstAddr: brd[:], Scope: linux.RT_SCOPE_LINK, Type: linux.RTN_BROADCAST, PrefSrc: ab[:]}))
			}
		} else {
			hasV6 = true
			ab := a.As16()
			out = append(out, kernel(inet.Route{Family: linux.AF_INET6, DstLen: 128, DstAddr: ab[:], Type: linux.RTN_LOCAL}))
		}
	}
	if hasV6 && !ni.Flags.Loopback {
		mc := netip.MustParseAddr("ff00::").As16()
		out = append(out, kernel(inet.Route{Family: linux.AF_INET6, DstLen: 8, DstAddr: mc[:], Type: linux.RTN_MULTICAST, Metric: ip6RtPrioAddrconf}))
	}
	return out
}

// routeReq is a parsed RTM_NEWROUTE or RTM_DELROUTE request.
type routeReq struct {
	// route is the route as stored (Table, Type, Metric, ... filled).
	route tcpip.Route
	// v6 is the family.
	v6 bool
	// rtType, proto and scope are the request's rtm_type, rtm_protocol and
	// rtm_scope; DELROUTE matches on them (0 and RT_SCOPE_NOWHERE match all).
	rtType, proto, scope uint8
	// prio is RTA_PRIORITY as sent (0 if absent).
	prio uint32
	// prefSrc is RTA_PREFSRC, if any.
	prefSrc netip.Addr
	// flags are the rtm_flags.
	flags uint32
}

// parseRoute parses a route request (rtm_to_fib_config, rtm_to_fib6_config)
// and checks what does not depend on the existing routes.
func (s *Stack) parseRoute(msg *nlmsg.Message) (routeReq, *syserr.Error) {
	var rtMsg linux.RouteMessage
	attrs, ok := msg.GetData(&rtMsg)
	if !ok {
		return routeReq{}, syserr.ErrInvalidArgument
	}
	var dest netip.Prefix
	switch rtMsg.Family {
	case linux.AF_INET:
		dest = header.IPv4EmptySubnet
	case linux.AF_INET6:
		dest = header.IPv6EmptySubnet
	default:
		return routeReq{}, syserr.ErrNotSupported
	}
	addressSize := dest.Addr().BitLen() / 8
	isNew := msg.Header().Type == linux.RTM_NEWROUTE

	req := routeReq{
		v6:     rtMsg.Family == linux.AF_INET6,
		rtType: rtMsg.Type,
		proto:  rtMsg.Protocol,
		scope:  rtMsg.Scope,
		flags:  rtMsg.Flags,
	}
	table := uint32(rtMsg.Table)
	var dstAddr, srcAddr, gwAddr, prefSrc []byte
	var oif int32
	var mtu uint32
	for !attrs.Empty() {
		ahdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			return routeReq{}, syserr.ErrInvalidArgument
		}
		attrs = rest

		switch ahdr.Type {
		case linux.RTA_DST:
			if len(value) < 1 {
				return routeReq{}, syserr.ErrInvalidArgument
			}
			dstAddr = value
		case linux.RTA_SRC:
			if len(value) < 1 {
				return routeReq{}, syserr.ErrInvalidArgument
			}
			srcAddr = value
		case linux.RTA_OIF:
			v := nlmsg.BytesView(value)
			outputInterface, ok := v.Int32()
			if !ok {
				return routeReq{}, syserr.ErrInvalidArgument
			}
			if _, exist := s.Interfaces()[outputInterface]; !exist {
				return routeReq{}, syserr.ErrNoDevice
			}
			oif = outputInterface
		case linux.RTA_GATEWAY:
			if len(value) < 1 {
				return routeReq{}, syserr.ErrInvalidArgument
			}
			gwAddr = value
		case linux.RTA_PRIORITY:
			v := nlmsg.BytesView(value)
			p, ok := v.Uint32()
			if !ok {
				return routeReq{}, syserr.ErrInvalidArgument
			}
			req.prio = p
		case linux.RTA_PREFSRC:
			if len(value) < addressSize {
				return routeReq{}, syserr.ErrInvalidArgument
			}
			prefSrc = value[:addressSize]
		case linux.RTA_TABLE:
			v := nlmsg.BytesView(value)
			t, ok := v.Uint32()
			if !ok {
				return routeReq{}, syserr.ErrInvalidArgument
			}
			table = t
		case linux.RTA_METRICS:
			m, err := parseRouteMetrics(value)
			if err != nil {
				return routeReq{}, err
			}
			mtu = m
		case linux.RTA_PREF:
			// IPv6 router preference: stored as medium only.
		default:
			log.Warningf("Unknown attribute: %v", ahdr.Type)
			return routeReq{}, syserr.ErrNotSupported
		}
	}
	req.route.Table = tableToStack(table)
	req.route.Metric = req.prio
	req.route.Protocol = rtMsg.Protocol
	req.route.Scope = rtMsg.Scope
	req.route.MTU = mtu
	req.route.NIC = tcpip.NICID(oif)

	if isNew {
		t, ok := routeTypeToStack(rtMsg.Type)
		switch {
		case ok:
			req.route.Type = t
		case rtMsg.Type == linux.RTN_UNSPEC && req.v6:
			// IPv6 treats an unspecified type as unicast.
			req.route.Type = tcpip.RouteUnicast
			req.rtType = linux.RTN_UNICAST
		case rtMsg.Type == linux.RTN_UNSPEC:
			return routeReq{}, syserr.ErrInvalidArgument
		case rtMsg.Type == linux.RTN_LOCAL || rtMsg.Type == linux.RTN_BROADCAST || rtMsg.Type == linux.RTN_ANYCAST ||
			rtMsg.Type == linux.RTN_MULTICAST || rtMsg.Type == linux.RTN_NAT || rtMsg.Type == linux.RTN_XRESOLVE:
			return routeReq{}, syserr.ErrNotSupported
		default:
			return routeReq{}, syserr.ErrInvalidArgument
		}
		if req.route.Type != tcpip.RouteUnicast && !req.v6 && (gwAddr != nil || oif != 0) {
			// fib_create_info: reject types have no nexthop.
			return routeReq{}, syserr.ErrInvalidArgument
		}
		if !req.v6 && rtMsg.Scope > linux.RT_SCOPE_HOST {
			return routeReq{}, syserr.ErrInvalidArgument
		}
		if req.v6 && req.route.Metric == 0 {
			req.route.Metric = ip6RtPrioUser
		}
	} else if t, ok := routeTypeToStack(rtMsg.Type); ok {
		req.route.Type = t
	}
	reject := req.route.Type != tcpip.RouteUnicast
	if reject {
		// Reject routes have no nexthop; IPv6 ignores one given.
		gwAddr, req.route.NIC = nil, 0
	}

	if gwAddr != nil {
		if len(gwAddr) < addressSize {
			return routeReq{}, syserr.ErrRange
		}
		gw, _ := netip.AddrFromSlice(gwAddr[:addressSize])
		req.route.Gateway = gw
	} else if dstAddr == nil && oif == 0 && isNew && !reject {
		return routeReq{}, syserr.ErrNoDevice
	}
	if dstAddr != nil {
		dst := make([]byte, addressSize)
		if copy(dst, dstAddr)*8 < int(rtMsg.DstLen) {
			return routeReq{}, syserr.ErrInvalidArgument
		}
		addr, ok := netip.AddrFromSlice(dst)
		if !ok {
			return routeReq{}, syserr.ErrInvalidArgument
		}
		dest = netip.PrefixFrom(addr, int(rtMsg.DstLen)).Masked()
	}
	req.route.Destination = dest
	if addr, ok := netip.AddrFromSlice(srcAddr); ok {
		req.route.SourceHint = addr
	}
	if addr, ok := netip.AddrFromSlice(prefSrc); ok {
		req.route.SourceHint = addr
		req.prefSrc = addr
	}
	return req, nil
}

// parseRouteMetrics reads the nested RTA_METRICS attribute, returning RTAX_MTU
// (0 if absent). Other metrics are accepted and ignored.
func parseRouteMetrics(nested []byte) (uint32, *syserr.Error) {
	var mtu uint32
	attrs := nlmsg.AttrsView(nested)
	for !attrs.Empty() {
		ahdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			return 0, syserr.ErrInvalidArgument
		}
		attrs = rest
		if ahdr.Type == linux.RTAX_MTU {
			v := nlmsg.BytesView(value)
			m, ok := v.Uint32()
			if !ok {
				return 0, syserr.ErrInvalidArgument
			}
			mtu = m
		}
	}
	return mtu, nil
}

// sameAlias reports whether a and b are in the same table with the same
// prefix and priority: Linux's fib_alias list of one key (IPv4) or routes of
// one metric (IPv6).
func sameAlias(a, b tcpip.Route) bool {
	return a.Table == b.Table && a.Destination == b.Destination && a.Metric == b.Metric
}

// sameRoute is sameAlias plus everything that makes two routes one fib_info.
func sameRoute(a, b tcpip.Route) bool {
	return sameAlias(a, b) && a.Type == b.Type && a.NIC == b.NIC && a.Gateway == b.Gateway &&
		a.Protocol == b.Protocol && a.Scope == b.Scope && a.SourceHint == b.SourceHint
}

// NewRoute implements inet.Stack.NewRoute (fib_table_insert, fib6_add_rt2node).
func (s *Stack) NewRoute(ctx context.Context, msg *nlmsg.Message) *syserr.Error {
	req, err := s.parseRoute(msg)
	if err != nil {
		return err
	}
	s.routeOpMu.Lock()
	defer s.routeOpMu.Unlock()
	if err := s.checkRoute(&req); err != nil {
		return err
	}
	rt := req.route

	flags := msg.Header().Flags
	var aliases []tcpip.Route
	sameDst := false
	for _, r := range s.Stack.GetAllRoutes() {
		if r.Table != rt.Table {
			continue
		}
		if r.Destination == rt.Destination {
			sameDst = true
			if r.Metric == rt.Metric {
				aliases = append(aliases, r)
			}
		}
	}

	replace := flags&linux.NLM_F_REPLACE != 0
	if len(aliases) > 0 {
		switch {
		case flags&linux.NLM_F_EXCL != 0:
			return syserr.ErrExists
		case replace:
			old := aliases[0]
			first := true
			s.Stack.RemoveRoutes(func(r tcpip.Route) bool {
				if first && sameRoute(r, old) {
					first = false
					return true
				}
				return false
			})
			s.Stack.AddRoute(rt)
			s.sendRouteEvent(ctx, rt, true /* added */, linux.NLM_F_REPLACE)
			return nil
		}
		for _, a := range aliases {
			// A perfect match is an error; IPv6 only compares the nexthop.
			if sameRoute(a, rt) || (req.v6 && a.NIC == rt.NIC && a.Gateway == rt.Gateway) {
				return syserr.ErrExists
			}
		}
	} else if !req.v6 && flags&linux.NLM_F_CREATE == 0 {
		// IPv6 only warns about the missing flag.
		return syserr.ErrNoFileOrDir
	}
	s.Stack.AddRoute(rt)
	s.sendRouteEvent(ctx, rt, true /* added */, newRouteFlags(rt, sameDst, flags))
	return nil
}

// RemoveRoute implements inet.Stack.RemoveRoute (fib_table_delete, ip6_route_del).
func (s *Stack) RemoveRoute(ctx context.Context, msg *nlmsg.Message) *syserr.Error {
	req, err := s.parseRoute(msg)
	if err != nil {
		return err
	}
	s.routeOpMu.Lock()
	defer s.routeOpMu.Unlock()
	found := false
	var removedRoute tcpip.Route
	s.Stack.RemoveRoutes(func(rt tcpip.Route) bool {
		// Like Linux, remove only the first matching route.
		if found || !req.matches(rt) {
			return false
		}
		found = true
		removedRoute = rt
		return true
	})
	if !found {
		return syserr.ErrNoProcess
	}
	s.sendRouteEvent(ctx, removedRoute, false /* added */, 0)
	return nil
}

// matches reports whether a DELROUTE request selects rt: the table and prefix
// always, the other fields when the request gives them (fib_table_delete with
// fib_nh_match, ip6_route_del).
func (req *routeReq) matches(rt tcpip.Route) bool {
	q := req.route
	switch {
	case rt.Table != q.Table || rt.Destination != q.Destination:
		return false
	case req.rtType != linux.RTN_UNSPEC && routeTypeFromStack(rt.Type) != req.rtType:
		return false
	case !req.v6 && req.scope != linux.RT_SCOPE_NOWHERE && rt.Scope != req.scope:
		return false
	case req.proto != 0 && rt.Protocol != req.proto:
		return false
	case req.prio != 0 && rt.Metric != req.prio:
		return false
	case q.Gateway.IsValid() && q.Gateway != rt.Gateway:
		return false
	case q.NIC != 0 && q.NIC != rt.NIC:
		return false
	case req.prefSrc.IsValid() && !req.v6 && req.prefSrc != rt.SourceHint:
		return false
	}
	return true
}

// newRouteFlags returns the nlmsg_flags of the RTM_NEWROUTE notification for
// rt, which was just added. reqFlags are the flags of the request that added
// it. sameDst is whether another route to the same destination already
// existed.
//
// As in fib_table_insert() and fib6_add_rt2node(), NLM_F_EXCL is reported
// only if no other route to the destination existed. NLM_F_APPEND is reported
// if it was requested and, for IPv4, another route to the destination existed.
func newRouteFlags(rt tcpip.Route, sameDst bool, reqFlags uint16) uint16 {
	flags := uint16(linux.NLM_F_CREATE)
	if !sameDst {
		flags |= linux.NLM_F_EXCL
	}
	v4 := rt.Destination.Addr().Is4()
	if reqFlags&linux.NLM_F_APPEND != 0 && (sameDst || !v4) {
		flags |= linux.NLM_F_APPEND
	}
	return flags
}

// checkRoute checks a new route against the stack's state: the nexthop
// (fib_check_nh*), which it completes with the output interface, and the
// preferred source (fib_valid_prefsrc).
func (s *Stack) checkRoute(req *routeReq) *syserr.Error {
	rt := &req.route
	if req.prefSrc.IsValid() && rt.Type == tcpip.RouteUnicast && !s.isLocalAddress(req.prefSrc) {
		return syserr.ErrInvalidArgument
	}
	if rt.Type != tcpip.RouteUnicast {
		return nil
	}
	if rt.Gateway.IsValid() {
		return s.checkGateway(req)
	}
	if rt.NIC == 0 {
		// fib_check_nh_nongw: a nexthop without gateway needs its device.
		return syserr.ErrNoDevice
	}
	return nil
}

// isLocalAddress reports whether a is assigned to a NIC.
func (s *Stack) isLocalAddress(a netip.Addr) bool {
	for _, ni := range s.Stack.NICInfo() {
		for _, pa := range ni.ProtocolAddresses {
			if pa.AddressWithPrefix.Addr() == a {
				return true
			}
		}
	}
	return false
}

// checkGateway is fib_check_nh_v4_gw (and ip6_route_check_nh): the gateway has
// to be reachable through a connected route, looked up in the route's table
// first, then everywhere else; it sets the output interface if the request
// has none.
func (s *Stack) checkGateway(req *routeReq) *syserr.Error {
	route := &req.route
	gw := route.Gateway
	if gw.IsUnspecified() || header.IsV6LinkLocalUnicastAddress(gw) {
		return nil
	}
	if req.flags&linux.RTNH_F_ONLINK != 0 {
		if !req.v6 && route.Scope >= linux.RT_SCOPE_LINK {
			return syserr.ErrInvalidArgument
		}
		return nil
	}
	if !req.v6 && route.Scope >= linux.RT_SCOPE_LINK {
		// The gateway lookup asks for a route of scope above the route's.
		return syserr.ErrNetworkUnreachable
	}
	connected := func(rt tcpip.Route) bool {
		return rt.Type == tcpip.RouteUnicast && (!rt.Gateway.IsValid() || rt.Gateway.IsUnspecified()) &&
			(route.NIC == 0 || rt.NIC == route.NIC) && rt.Destination.Contains(gw)
	}
	all := s.Stack.GetAllRoutes()
	for _, pass := range []bool{true, false} {
		for _, rt := range all {
			if (rt.Table == route.Table) == pass && connected(rt) {
				route.NIC = rt.NIC
				return nil
			}
		}
	}
	nics := s.Stack.NICInfo()
	for _, id := range slices.Sorted(maps.Keys(nics)) {
		if route.NIC != 0 && id != route.NIC {
			continue
		}
		for _, a := range nics[id].ProtocolAddresses {
			if subnet := a.AddressWithPrefix.Masked(); subnet.Contains(gw) {
				route.NIC = id
				return nil
			}
		}
	}
	if req.v6 {
		return syserr.ErrHostUnreachable
	}
	return syserr.ErrNetworkUnreachable
}
