// Copyright 2018 The gVisor Authors.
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

// Package route provides a NETLINK_ROUTE socket protocol.
package route

import (
	"bytes"
	"encoding/binary"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// commandKind describes the operational class of a message type.
//
// The route message types use the lower 2 bits of the type to describe class
// of command.
type commandKind int

const (
	kindNew commandKind = 0x0
	kindDel commandKind = 0x1
	kindGet commandKind = 0x2
	kindSet commandKind = 0x3
)

func typeKind(typ uint16) commandKind {
	return commandKind(typ & 0x3)
}

// Protocol implements netlink.Protocol.
//
// +stateify savable
type Protocol struct{}

var _ netlink.Protocol = (*Protocol)(nil)

// NewProtocol creates a NETLINK_ROUTE netlink.Protocol.
func NewProtocol(t *kernel.Task) (netlink.Protocol, *syserr.Error) {
	return &Protocol{}, nil
}

// Protocol implements netlink.Protocol.Protocol.
func (p *Protocol) Protocol() int {
	return linux.NETLINK_ROUTE
}

// CanSend implements netlink.Protocol.CanSend.
func (p *Protocol) CanSend() bool {
	return true
}

// Receive implements netlink.Protocol.Receive.
// From net/core/rtnetlink.c:rtnetlink_rcv.
func (p *Protocol) Receive(ctx context.Context, s *netlink.Socket, buf []byte) *syserr.Error {
	return s.ProcessMessages(ctx, buf)
}

// dumpLinks handles RTM_GETLINK dump requests.
func (p *Protocol) dumpLinks(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	// NLM_F_DUMP + RTM_GETLINK messages are supposed to include an
	// ifinfomsg. However, Linux <3.9 only checked for rtgenmsg, and some
	// userspace applications (including glibc) still include rtgenmsg.
	// Linux has a workaround based on the total message length.
	//
	// Of the attributes that may follow, only IFLA_MASTER is honoured
	// (linkDumpMaster); IFLA_EXT_MASK is not supported.

	// The RTM_GETLINK dump response is a set of messages each containing
	// an InterfaceInfoMessage followed by a set of netlink attributes.

	// We always send back an NLMSG_DONE.
	ms.Multi = true

	stack := s.Stack()
	if stack == nil {
		// No network devices.
		return nil
	}

	ifaces := stack.Interfaces()
	for _, idx := range dumpedLinks(stack.InterfaceIDs(), ifaces, linkDumpMaster(msg)) {
		p.AddNewLinkMessage(ms, idx, ifaces[idx])
	}

	return nil
}

// linkDumpMaster is the IFLA_MASTER of an RTM_GETLINK dump request, 0 when it has none (or only an rtgenmsg). Linux
// filters the dump by it (rtnl_dump_ifinfo, link_master_filtered); netavark removes a bridge only when the dump of its
// ports is empty (node net-network-create-netlink-dump).
func linkDumpMaster(msg *nlmsg.Message) uint32 {
	var ifi linux.InterfaceInfoMessage
	attrs, ok := msg.GetData(&ifi)
	if !ok {
		return 0
	}
	for !attrs.Empty() {
		ahdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			return 0
		}
		attrs = rest
		if ahdr.Type == linux.IFLA_MASTER {
			v := nlmsg.BytesView(value)
			if m, ok := v.Uint32(); ok {
				return m
			}
		}
	}
	return 0
}

// dumpedLinks are the interfaces of ids a dump filtered by master reports: those whose master it is, or all for 0.
func dumpedLinks(ids []int32, ifaces map[int32]inet.Interface, master uint32) []int32 {
	if master == 0 {
		return ids
	}
	var out []int32
	for _, idx := range ids {
		if ifaces[idx].Master == master {
			out = append(out, idx)
		}
	}
	return out
}

// getLinks handles RTM_GETLINK requests.
func (p *Protocol) getLink(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		// No network devices.
		return nil
	}

	// Parse message.
	var ifi linux.InterfaceInfoMessage
	attrs, ok := msg.GetData(&ifi)
	if !ok {
		return syserr.ErrInvalidArgument
	}

	// Parse attributes.
	var byName []byte
	for !attrs.Empty() {
		ahdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		attrs = rest

		switch ahdr.Type {
		case linux.IFLA_IFNAME:
			if len(value) < 1 {
				return syserr.ErrInvalidArgument
			}
			byName = value[:len(value)-1]

			// TODO(gvisor.dev/issue/578): Support IFLA_EXT_MASK.
		}
	}

	found := false
	for idx, i := range stack.Interfaces() {
		switch {
		case ifi.Index > 0:
			if idx != ifi.Index {
				continue
			}
		case byName != nil:
			if string(byName) != i.Name {
				continue
			}
		default:
			// Criteria not specified.
			return syserr.ErrInvalidArgument
		}

		p.AddNewLinkMessage(ms, idx, i)
		found = true
		break
	}
	if !found {
		return syserr.ErrNoDevice
	}
	return nil
}

// newLink handles RTM_NEWLINK requests.
func (p *Protocol) newLink(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		// No network stack.
		return syserr.ErrProtocolNotSupported
	}

	return stack.SetInterface(ctx, msg)
}

// setLink handles RTM_SETLINK requests.
func (p *Protocol) setLink(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		// No network stack.
		return syserr.ErrProtocolNotSupported
	}

	// Linux's rtnl_setlink ignores NLM_F_CREATE and NLM_F_EXCL (they only
	// matter to RTM_NEWLINK); netavark sends both when bringing up lo.
	return stack.SetInterface(ctx, msg)
}

// delLink handles RTM_DELLINK requests.
func (p *Protocol) delLink(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		// No network stack.
		return syserr.ErrProtocolNotSupported
	}

	var ifinfomsg linux.InterfaceInfoMessage
	attrs, ok := msg.GetData(&ifinfomsg)
	if !ok {
		return syserr.ErrInvalidArgument
	}
	if ifinfomsg.Index == 0 {
		// The index is unspecified, search by the interface name.
		ahdr, value, _, ok := attrs.ParseFirst()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		switch ahdr.Type {
		case linux.IFLA_IFNAME:
			if len(value) < 1 {
				return syserr.ErrInvalidArgument
			}
			ifname := string(value[:len(value)-1])
			for idx, ifa := range stack.Interfaces() {
				if ifname == ifa.Name {
					ifinfomsg.Index = idx
					break
				}
			}
		default:
			return syserr.ErrInvalidArgument
		}
		if ifinfomsg.Index == 0 {
			return syserr.ErrNoDevice
		}
	}
	return syserr.FromError(stack.RemoveInterface(ctx, ifinfomsg.Index))
}

func writeLinkInfo(m *nlmsg.Message, idx int32, i inet.Interface) {
	m.Put(&linux.InterfaceInfoMessage{
		Family: linux.AF_UNSPEC,
		Type:   i.DeviceType,
		Index:  idx,
		Flags:  i.Flags,
	})

	m.PutAttrString(linux.IFLA_IFNAME, i.Name)
	m.PutAttr(linux.IFLA_MTU, primitive.AllocateUint32(i.MTU))

	// IFLA_OPERSTATE is RFC 2863. Report IF_OPER_UP when IFF_RUNNING is set,
	// otherwise IF_OPER_DOWN.
	operState := uint8(linux.IF_OPER_DOWN)
	if i.Flags&linux.IFF_RUNNING != 0 {
		operState = linux.IF_OPER_UP
	}
	m.PutAttr(linux.IFLA_OPERSTATE, primitive.AllocateUint8(operState))

	mac := make([]byte, 6)
	brd := mac
	if len(i.Addr) > 0 {
		mac = i.Addr
		brd = bytes.Repeat([]byte{0xff}, len(i.Addr))
	}
	m.PutAttr(linux.IFLA_ADDRESS, primitive.AsByteSlice(mac))
	m.PutAttr(linux.IFLA_BROADCAST, primitive.AsByteSlice(brd))
	if i.Link != 0 {
		// A veth end reports its peer's ifindex, as Linux does; netavark
		// reads it from the container side to find the host veth. Linux also
		// adds IFLA_LINK_NETNSID for a peer in another netns, which we skip.
		m.PutAttr(linux.IFLA_LINK, primitive.AllocateUint32(i.Link))
	}
	if i.Master != 0 {
		m.PutAttr(linux.IFLA_MASTER, primitive.AllocateUint32(i.Master))
	}

	if i.Kind != "" {
		var nestedAttrs nlmsg.NestedAttr
		nestedAttrs.PutAttrString(linux.IFLA_INFO_KIND, i.Kind)
		m.PutNestedAttr(linux.IFLA_LINKINFO, nestedAttrs)
	}

	// TODO(gvisor.dev/issue/578): There are many more attributes.
}

// AddNewLinkMessage appends an RTM_NEWLINK message for the given interface into
// the message set.
// AddNewLinkMessage implements netlink.RouteProtocol.AddNewLinkMessage.
func (p *Protocol) AddNewLinkMessage(ms *nlmsg.MessageSet, idx int32, i inet.Interface) {
	m := ms.AddMessage(linux.NetlinkMessageHeader{
		Type: linux.RTM_NEWLINK,
	})
	writeLinkInfo(m, idx, i)
}

// AddDelLinkMessage appends an RTM_DELLINK message for the given interface into
// the message set.
// AddDelLinkMessage implements netlink.RouteProtocol.AddDelLinkMessage.
func (p *Protocol) AddDelLinkMessage(ms *nlmsg.MessageSet, idx int32, i inet.Interface) {
	m := ms.AddMessage(linux.NetlinkMessageHeader{
		Type: linux.RTM_DELLINK,
	})
	writeLinkInfo(m, idx, i)
}

// dumpAddrs handles RTM_GETADDR dump requests.
func (p *Protocol) dumpAddrs(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	// RTM_GETADDR dump requests need not contain anything more than the
	// netlink header and 1 byte protocol family common to all
	// NETLINK_ROUTE requests.
	family := dumpFamily(msg)

	// The RTM_GETADDR dump response is a set of RTM_NEWADDR messages each
	// containing an InterfaceAddrMessage followed by a set of netlink
	// attributes.

	// We always send back an NLMSG_DONE.
	ms.Multi = true

	stack := s.Stack()
	if stack == nil {
		// No network devices.
		return nil
	}

	ifAddrs := stack.InterfaceAddrs()
	interfaces := stack.Interfaces()
	for _, id := range stack.InterfaceIDs() {
		iface := interfaces[id]
		for _, a := range ifAddrs[id] {
			if family != linux.AF_UNSPEC && a.Family != family {
				continue
			}
			p.AddAddrMessage(ms, linux.RTM_NEWADDR, id, iface, a)
		}
	}

	return nil
}

// AddAddrMessage appends an RTM_NEWADDR or RTM_DELADDR (typ) message for the
// address a of interface i into the message set. It produces the same layout
// as the RTM_GETADDR dump.
// AddAddrMessage implements netlink.RouteProtocol.AddAddrMessage.
func (p *Protocol) AddAddrMessage(ms *nlmsg.MessageSet, typ uint16, idx int32, i inet.Interface, a inet.InterfaceAddr) {
	scope := linux.RT_SCOPE_UNIVERSE
	if (i.Flags & linux.IFF_LOOPBACK) != 0 {
		scope = linux.RT_SCOPE_HOST
	}
	// Addresses are permanent: gVisor keeps no lifetimes. Android's parser
	// (RtNetlinkAddressMessage.parse) rejects a message without IFA_FLAGS.
	// Follows inet_fill_ifaddr / inet6_fill_ifaddr (Linux 6.6).
	flags := uint32(a.Flags) | linux.IFA_F_PERMANENT
	m := ms.AddMessage(linux.NetlinkMessageHeader{
		Type: typ,
	})

	m.Put(&linux.InterfaceAddrMessage{
		Family:    a.Family,
		PrefixLen: a.PrefixLen,
		Flags:     uint8(flags),
		Scope:     uint8(scope),
		Index:     uint32(idx),
	})

	addr := primitive.ByteSlice([]byte(a.Addr))
	if a.Family == linux.AF_INET {
		m.PutAttr(linux.IFA_ADDRESS, &addr)
		m.PutAttr(linux.IFA_LOCAL, &addr)
		if i.Name != "" {
			m.PutAttrString(linux.IFA_LABEL, i.Name)
		}
		// The kernel sets the broadcast address of broadcast-capable
		// prefixes (devinet_ioctl, SIOCSIFADDR), never on loopback. An
		// address added by netlink without IFA_BROADCAST has none on
		// Linux; gVisor does not track that and always reports it.
		if a.PrefixLen < 31 && len(a.Addr) == 4 && i.Flags&linux.IFF_LOOPBACK == 0 {
			mask := ^uint32(0) << (32 - a.PrefixLen)
			ip := binary.BigEndian.Uint32(a.Addr)
			var brd [4]byte
			binary.BigEndian.PutUint32(brd[:], ip|^mask)
			b := primitive.ByteSlice(brd[:])
			m.PutAttr(linux.IFA_BROADCAST, &b)
		}
	} else {
		m.PutAttr(linux.IFA_ADDRESS, &addr)
	}
	// prefered and valid are infinite; the stamps stay 0.
	var ci [linux.IfaCacheInfoSize]byte
	binary.LittleEndian.PutUint32(ci[0:], linux.IFA_INFINITE_LIFE_TIME)
	binary.LittleEndian.PutUint32(ci[4:], linux.IFA_INFINITE_LIFE_TIME)
	cache := primitive.ByteSlice(ci[:])
	m.PutAttr(linux.IFA_CACHEINFO, &cache)
	f := primitive.Uint32(flags)
	m.PutAttr(linux.IFA_FLAGS, &f)
}

// commonPrefixLen reports the length of the longest IP address prefix.
// This is a simplified version from Golang's src/net/addrselect.go.
func commonPrefixLen(a, b []byte) (cpl int) {
	if len(a) != len(b) {
		return 0
	}

	for len(a) > 0 {
		if a[0] == b[0] {
			cpl += 8
			a = a[1:]
			b = b[1:]
			continue
		}
		bits := 8
		ab, bb := a[0], b[0]
		for {
			ab >>= 1
			bb >>= 1
			bits--
			if ab == bb {
				cpl += bits
				return
			}
		}
	}
	return
}

// fillRoute returns the Route using LPM algorithm. Refer to Linux's
// net/ipv4/route.c:rt_fill_info().
func fillRoute(routes []inet.Route, family uint8, addr []byte) (inet.Route, *syserr.Error) {
	idx := -1    // Index of the Route rule to be returned.
	idxDef := -1 // Index of the default route rule.
	prefix := 0  // Current longest prefix.
	for i, route := range routes {
		if route.Family != family {
			continue
		}

		if len(route.GatewayAddr) > 0 && route.DstLen == 0 {
			idxDef = i
			continue
		}

		cpl := commonPrefixLen(addr, route.DstAddr)
		if cpl < int(route.DstLen) {
			continue
		}
		cpl = int(route.DstLen)
		if cpl > prefix {
			idx = i
			prefix = cpl
		}
	}
	if idx == -1 {
		idx = idxDef
	}
	if idx == -1 {
		return inet.Route{}, syserr.ErrNetworkUnreachable
	}

	route := routes[idx]
	if family == linux.AF_INET {
		route.DstLen = 32
	} else {
		route.DstLen = 128
	}
	route.DstAddr = addr
	route.Flags |= linux.RTM_F_CLONED // This route is cloned.
	return route, nil
}

// parseForDestination parses a message as format of RouteMessage-RtAttr-dst.
func parseForDestination(msg *nlmsg.Message) (uint8, []byte, *syserr.Error) {
	var rtMsg linux.RouteMessage
	attrs, ok := msg.GetData(&rtMsg)
	if !ok {
		return 0, nil, syserr.ErrInvalidArgument
	}

	var addrSize int
	switch rtMsg.Family {
	case linux.AF_INET:
		addrSize = header.IPv4AddressSize
	case linux.AF_INET6:
		addrSize = header.IPv6AddressSize
	default:
		return 0, nil, syserr.ErrNotSupported
	}

	for !attrs.Empty() {
		hdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			break
		}
		attrs = rest
		if hdr.Type == linux.RTA_DST {
			if len(value) < addrSize {
				return 0, nil, syserr.ErrInvalidArgument
			}
			return rtMsg.Family, value[:addrSize], nil
		}
	}
	return 0, nil, syserr.ErrInvalidArgument
}

// newRoute handles RTM_NEWROUTE requests.
func (p *Protocol) newRoute(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		// No network routes.
		return syserr.ErrProtocolNotSupported
	}

	if msg.Header().Flags&linux.NLM_F_REQUEST != linux.NLM_F_REQUEST {
		return syserr.ErrProtocolNotSupported
	}
	return stack.NewRoute(withOrigin(ctx, s, msg), msg)
}

// deleteRoute handles RTM_DELROUTE requests.
func (p *Protocol) deleteRoute(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		return syserr.ErrNoNet
	}
	if msg.Header().Flags&linux.NLM_F_REQUEST != linux.NLM_F_REQUEST {
		return syserr.ErrProtocolNotSupported
	}
	return stack.RemoveRoute(withOrigin(ctx, s, msg), msg)
}

// routeQuery parses an RTM_GETROUTE get request: the flow whose route is asked
// for (inet_rtm_getroute, rtm_valid_getroute_req).
func routeQuery(msg *nlmsg.Message) (inet.RouteQuery, *syserr.Error) {
	var rtMsg linux.RouteMessage
	attrs, ok := msg.GetData(&rtMsg)
	if !ok {
		return inet.RouteQuery{}, syserr.ErrInvalidArgument
	}
	var addrSize int
	switch rtMsg.Family {
	case linux.AF_INET:
		addrSize = header.IPv4AddressSize
	case linux.AF_INET6:
		addrSize = header.IPv6AddressSize
	default:
		return inet.RouteQuery{}, syserr.ErrNotSupported
	}
	q := inet.RouteQuery{Family: rtMsg.Family, LookupTable: rtMsg.Flags&linux.RTM_F_LOOKUP_TABLE != 0}
	for !attrs.Empty() {
		hdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			return inet.RouteQuery{}, syserr.ErrInvalidArgument
		}
		attrs = rest
		v := nlmsg.BytesView(value)
		switch hdr.Type {
		case linux.RTA_DST, linux.RTA_SRC:
			if len(value) < addrSize {
				return inet.RouteQuery{}, syserr.ErrInvalidArgument
			}
			if hdr.Type == linux.RTA_DST {
				q.Dst = value[:addrSize]
			} else {
				q.Src = value[:addrSize]
			}
		case linux.RTA_MARK, linux.RTA_UID:
			n, ok := v.Uint32()
			if !ok {
				return inet.RouteQuery{}, syserr.ErrInvalidArgument
			}
			if hdr.Type == linux.RTA_MARK {
				q.Mark = n
			} else {
				q.UID = n
			}
		case linux.RTA_OIF, linux.RTA_IIF:
			n, ok := v.Int32()
			if !ok {
				return inet.RouteQuery{}, syserr.ErrInvalidArgument
			}
			if hdr.Type == linux.RTA_OIF {
				q.OIF = n
			} else {
				q.IIF = n
			}
		}
	}
	if q.Dst == nil {
		return inet.RouteQuery{}, syserr.ErrInvalidArgument
	}
	return q, nil
}

// dumpFilterTable is the table an RTM_GETROUTE dump asks for: rtm_table or
// RTA_TABLE (ip_valid_fib_dump_req), 0 for all tables.
func dumpFilterTable(msg *nlmsg.Message) uint32 {
	var rtMsg linux.RouteMessage
	attrs, ok := msg.GetData(&rtMsg)
	if !ok {
		return 0
	}
	table := uint32(rtMsg.Table)
	for !attrs.Empty() {
		hdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			break
		}
		attrs = rest
		if hdr.Type == linux.RTA_TABLE {
			v := nlmsg.BytesView(value)
			if t, ok := v.Uint32(); ok {
				table = t
			}
		}
	}
	return table
}

// dumpRoutes handles RTM_GETROUTE requests.
func (p *Protocol) dumpRoutes(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	// RTM_GETROUTE dump requests need not contain anything more than the
	// netlink header and 1 byte protocol family common to all
	// NETLINK_ROUTE requests.

	stack := s.Stack()
	if stack == nil {
		// No network routes.
		return nil
	}

	hdr := msg.Header()
	policy, hasPolicy := stack.(inet.PolicyRouter)

	if hdr.Flags&(linux.NLM_F_DUMP|linux.NLM_F_ROOT) != 0 {
		// We always send back an NLMSG_DONE.
		ms.Multi = true
		var routeTables []inet.Route
		if hasPolicy {
			routeTables = policy.AllRoutes()
		} else {
			routeTables = stack.RouteTable()
		}
		family := dumpFamily(msg)
		// A dump asks for one table with rtm_table or RTA_TABLE only when the
		// socket sets NETLINK_GET_STRICT_CHK (inet_dump_fib, ip_valid_fib_dump_req);
		// otherwise Linux dumps every table.
		var table uint32
		if s.StrictCheck() {
			table = dumpFilterTable(msg)
		}
		for _, rt := range routeTables {
			if family != linux.AF_UNSPEC && rt.Family != family {
				continue
			}
			if table != 0 && rt.Table != table {
				continue
			}
			p.AddRouteMessage(ms, linux.RTM_NEWROUTE, 0, rt, nil)
		}
		return nil
	}
	if hdr.Flags&linux.NLM_F_REQUEST == 0 {
		// TODO(b/68878065): Only above cases are supported.
		return syserr.ErrNotSupported
	}

	if hasPolicy {
		q, err := routeQuery(msg)
		if err != nil {
			return err
		}
		rt, err := policy.LookupRoute(q)
		if err != nil {
			return err
		}
		p.AddRouteMessage(ms, linux.RTM_NEWROUTE, 0, rt, nil)
		return nil
	}
	family, dst, err := parseForDestination(msg)
	if err != nil {
		return err
	}
	route, err := fillRoute(stack.RouteTable(), family, dst)
	if err != nil {
		return err
	}
	var prefSrc []byte
	if route.OutputInterface != 0 {
		for _, a := range stack.InterfaceAddrs()[route.OutputInterface] {
			if a.Family == route.Family {
				prefSrc = a.Addr
				break
			}
		}
	}
	p.AddRouteMessage(ms, linux.RTM_NEWROUTE, 0, route, prefSrc)
	return nil
}

// AddRouteMessage appends an RTM_NEWROUTE or RTM_DELROUTE (typ) message for rt
// into the message set. It produces the same layout as the
// RTM_GETROUTE dump (fib_dump_info, rt6_fill_node). RTA_PREFSRC is prefSrc if
// that is non-empty, else rt.PrefSrc.
// AddRouteMessage implements netlink.RouteProtocol.AddRouteMessage.
func (p *Protocol) AddRouteMessage(ms *nlmsg.MessageSet, typ uint16, nlFlags uint16, rt inet.Route, prefSrc []byte) {
	m := ms.AddMessage(linux.NetlinkMessageHeader{
		Type:  typ,
		Flags: nlFlags,
	})

	table := rt.Table
	if table == 0 {
		table = linux.RT_TABLE_MAIN
	}
	hdrTable := uint8(linux.RT_TABLE_COMPAT)
	if table < 256 {
		hdrTable = uint8(table)
	}
	m.Put(&linux.RouteMessage{
		Family: rt.Family,
		DstLen: rt.DstLen,
		SrcLen: rt.SrcLen,
		TOS:    rt.TOS,

		Table:    hdrTable,
		Protocol: rt.Protocol,
		Scope:    rt.Scope,
		Type:     rt.Type,

		Flags: rt.Flags,
	})

	m.PutAttr(linux.RTA_TABLE, primitive.AllocateUint32(table))
	if rt.DstLen > 0 {
		m.PutAttr(linux.RTA_DST, primitive.AsByteSlice(rt.DstAddr))
	}
	if rt.SrcLen > 0 {
		m.PutAttr(linux.RTA_SRC, primitive.AsByteSlice(rt.SrcAddr))
	}
	// IPv6 always reports the metric, IPv4 only a non-zero one.
	if rt.Metric != 0 || rt.Family == linux.AF_INET6 {
		m.PutAttr(linux.RTA_PRIORITY, primitive.AllocateUint32(rt.Metric))
	}
	if len(prefSrc) == 0 {
		prefSrc = rt.PrefSrc
	}
	if len(prefSrc) > 0 {
		m.PutAttr(linux.RTA_PREFSRC, primitive.AsByteSlice(prefSrc))
	}
	if rt.OutputInterface != 0 {
		m.PutAttr(linux.RTA_OIF, primitive.AllocateInt32(rt.OutputInterface))
	}
	if len(rt.GatewayAddr) > 0 {
		m.PutAttr(linux.RTA_GATEWAY, primitive.AsByteSlice(rt.GatewayAddr))
	}
	if rt.Family == linux.AF_INET6 {
		// Router preference: medium.
		m.PutAttr(linux.RTA_PREF, primitive.AllocateUint8(0))
	}

	// TODO(gvisor.dev/issue/578): There are many more attributes.
}

// withOrigin returns a context under which changes made while handling msg are
// announced to multicast groups with the requester's port ID and sequence
// number, like rtmsg_ifa() and rtnl_notify().
func withOrigin(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message) context.Context {
	return inet.WithNetlinkOrigin(ctx, inet.NetlinkOrigin{PortID: s.GetPortID(), Seq: msg.Header().Seq})
}

// newAddr handles RTM_NEWADDR requests.
func (p *Protocol) newAddr(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		// No network stack.
		return syserr.ErrProtocolNotSupported
	}

	var ifa linux.InterfaceAddrMessage
	attrs, ok := msg.GetData(&ifa)
	if !ok {
		return syserr.ErrInvalidArgument
	}

	// IFA_LOCAL is the local address of the interface. IFA_ADDRESS is the
	// prefix or peer address. If an IPv6 request has no IFA_LOCAL,
	// IFA_ADDRESS is the local address.
	var local, address, label []byte
	for !attrs.Empty() {
		ahdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		attrs = rest

		switch ahdr.Type {
		case linux.IFA_UNSPEC:
		case linux.IFA_LOCAL:
			local = value
		case linux.IFA_ADDRESS:
			address = value
		case linux.IFA_LABEL:
			// Only IPv4 addresses have labels.
			if ifa.Family != linux.AF_INET {
				break
			}
			if len(value) == 0 || len(bytes.TrimSuffix(value, []byte{0})) >= linux.IFNAMSIZ {
				return syserr.ErrRange
			}
			label = value
		case linux.IFA_BROADCAST:
			// TODO(b/340929168): support IFA_BROADCAST. The standard
			// broadcast address (the last IP address of the subnet) is
			// used by default.
		default:
			ctx.Warningf("Unknown attribute: %v", ahdr.Type)
			return syserr.ErrNotSupported
		}
	}

	addr := local
	if addr == nil && ifa.Family == linux.AF_INET6 {
		addr = address
	}
	if addr == nil {
		return syserr.ErrInvalidArgument
	}

	// gVisor keeps no label for each address. The address dump reports the
	// interface name as the label.
	if label != nil {
		name, _, _ := bytes.Cut(label, []byte{0})
		if iface, ok := stack.Interfaces()[int32(ifa.Index)]; ok && string(name) != iface.Name {
			return syserr.ErrNotSupported
		}
	}

	err := stack.AddInterfaceAddr(withOrigin(ctx, s, msg), int32(ifa.Index), inet.InterfaceAddr{
		Family:    ifa.Family,
		PrefixLen: ifa.PrefixLen,
		Flags:     ifa.Flags,
		Addr:      addr,
	})
	if linuxerr.Equals(linuxerr.EEXIST, err) {
		flags := msg.Header().Flags
		if flags&linux.NLM_F_EXCL != 0 {
			return syserr.ErrExists
		}
	} else if err != nil {
		return syserr.ErrInvalidArgument
	}
	return nil
}

// delAddr handles RTM_DELADDR requests.
func (p *Protocol) delAddr(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		// No network stack.
		return syserr.ErrProtocolNotSupported
	}

	var ifa linux.InterfaceAddrMessage
	attrs, ok := msg.GetData(&ifa)
	if !ok {
		return syserr.ErrInvalidArgument
	}

	for !attrs.Empty() {
		ahdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		attrs = rest

		// NOTE: A netlink message will contain multiple header attributes.
		// Both the IFA_ADDRESS and IFA_LOCAL attributes are typically sent
		// with IFA_ADDRESS being a prefix address and IFA_LOCAL being the
		// local interface address. We use the local interface address to
		// remove the address and ignore the IFA_ADDRESS.
		switch ahdr.Type {
		case linux.IFA_LOCAL:
			err := stack.RemoveInterfaceAddr(withOrigin(ctx, s, msg), int32(ifa.Index), inet.InterfaceAddr{
				Family:    ifa.Family,
				PrefixLen: ifa.PrefixLen,
				Flags:     ifa.Flags,
				Addr:      value,
			})
			if err != nil {
				return syserr.ErrBadLocalAddress
			}
		case linux.IFA_ADDRESS:
		default:
			return syserr.ErrNotSupported
		}
	}

	return nil
}

// dumpFamily returns the address family that an RTM_GETADDR or RTM_GETROUTE
// dump is restricted to, or AF_UNSPEC if it covers all families. As in Linux,
// families without a dedicated dump handler fall back to the AF_UNSPEC one.
// See net/core/rtnetlink.c:rtnetlink_rcv_msg.
func dumpFamily(msg *nlmsg.Message) uint8 {
	var family primitive.Uint8
	if _, ok := msg.GetData(&family); !ok {
		return linux.AF_UNSPEC
	}
	switch uint8(family) {
	case linux.AF_INET, linux.AF_INET6:
		return uint8(family)
	default:
		return linux.AF_UNSPEC
	}
}

// ProcessMessage implements netlink.Protocol.ProcessMessage.
func (p *Protocol) ProcessMessage(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	hdr := msg.Header()

	// All messages start with a 1 byte protocol family.
	var family primitive.Uint8
	if _, ok := msg.GetData(&family); !ok {
		// Linux ignores messages missing the protocol family. See
		// net/core/rtnetlink.c:rtnetlink_rcv_msg.
		return nil
	}

	// Non-GET message types require CAP_NET_ADMIN.
	if typeKind(hdr.Type) != kindGet {
		if !s.NetworkNamespace().HasCapability(ctx, linux.CAP_NET_ADMIN) {
			return syserr.ErrNotPermittedNet
		}
	}

	if typeKind(hdr.Type) == kindGet && hdr.Flags&(linux.NLM_F_DUMP|linux.NLM_F_ROOT) != 0 {
		// TODO(b/68878065): Only the dump variant of the types below are
		// supported.
		switch hdr.Type {
		case linux.RTM_GETLINK:
			return p.dumpLinks(ctx, s, msg, ms)
		case linux.RTM_GETADDR:
			return p.dumpAddrs(ctx, s, msg, ms)
		case linux.RTM_GETROUTE:
			return p.dumpRoutes(ctx, s, msg, ms)
		case linux.RTM_GETRULE:
			return p.dumpRules(ctx, s, msg, ms)
		default:
			return syserr.ErrNotSupported
		}
	} else if hdr.Flags&linux.NLM_F_REQUEST != 0 {
		switch hdr.Type {
		case linux.RTM_NEWLINK:
			return p.newLink(ctx, s, msg, ms)
		case linux.RTM_GETLINK:
			return p.getLink(ctx, s, msg, ms)
		case linux.RTM_DELLINK:
			return p.delLink(ctx, s, msg, ms)
		case linux.RTM_SETLINK:
			// RTM_NEWLINK is backward compatible to RTM_SETLINK.
			return p.setLink(ctx, s, msg, ms)
		case linux.RTM_NEWROUTE:
			return p.newRoute(ctx, s, msg, ms)
		case linux.RTM_GETROUTE:
			return p.dumpRoutes(ctx, s, msg, ms)
		case linux.RTM_DELROUTE:
			return p.deleteRoute(ctx, s, msg, ms)
		case linux.RTM_GETADDR:
			return p.dumpAddrs(ctx, s, msg, ms)
		case linux.RTM_NEWADDR:
			return p.newAddr(ctx, s, msg, ms)
		case linux.RTM_DELADDR:
			return p.delAddr(ctx, s, msg, ms)
		case linux.RTM_NEWRULE:
			return p.newRule(ctx, s, msg, ms)
		case linux.RTM_DELRULE:
			return p.delRule(ctx, s, msg, ms)
		default:
			return syserr.ErrNotSupported
		}
	}
	return syserr.ErrNotSupported
}

// init registers the NETLINK_ROUTE provider.
func init() {
	netlink.RegisterProvider(linux.NETLINK_ROUTE, NewProtocol)
}
