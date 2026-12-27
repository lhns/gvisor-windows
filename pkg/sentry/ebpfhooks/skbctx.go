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

package ebpfhooks

import (
	"encoding/binary"
	"math/bits"
	"sync"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// linearCap bounds the linear head a program with direct packet access sees:
// the IP and transport headers and as much payload as fits. A program that
// wants more uses LD_ABS or the helpers, which read the whole packet. Linux's
// linear head (skb_headlen) is also only a part of a large skb.
const linearCap = 2048

// Offsets LD_ABS and LD_IND use for the network and mac headers (SKF_NET_OFF,
// SKF_LL_OFF in include/uapi/linux/filter.h).
const (
	skfNetOff = -0x100000
	skfLLOff  = -0x200000
)

// SkbCtx is the context of a cgroup-skb (and socket filter) program: a
// __sk_buff over a stack.PacketBuffer, seen from its network header on, as
// __cgroup_bpf_run_filter_skb does (it pulls skb->data to the network header).
// Get one with NewSkbCtx and give it back with Release; it does not allocate
// per packet.
//
// The packet is [link header] [network header] [transport header] [data] of
// the PacketBuffer. Fields follow bpf_convert_ctx_access (net/core/filter.c).
// What netstack does not have is listed at the field.
type SkbCtx struct {
	pk      *stack.PacketBuffer
	sock    *SockState
	ingress bool
	clock   ctx.Clock

	// base is how far into the network-header view skb->data starts: 0 for
	// cgroup-skb and xt_bpf, which see the packet from the network header, and
	// the network header's length for a socket filter at transport delivery
	// (sk_filter_trim_cap runs with skb->data at the transport header).
	base int

	// Per-run scratch: __sk_buff.cb (zero before each program, as the saved
	// kernel cb content cannot be reproduced), and the fields a program may
	// write that have no PacketBuffer counterpart (they live as long as the
	// run).
	cb           [5]uint32
	priority     uint32
	queueMapping uint32
	tcIndex      uint32
	tstamp       uint64

	task struct {
		set                 bool
		tgid, pid, uid, gid uint32
	}

	// Packet geometry, computed once.
	parsed         bool
	pktV4, pktV6   bool
	src, dst       [16]byte // addresses as in the packet (4 bytes used for IPv4)
	sport, dport   uint16   // host order
	transportProto uint8

	direct  bool // the running program has direct packet access
	linDone bool
	linLink int // bytes of link header at the start of lin
	linLen  int
	lin     [linearCap]byte
}

var skbPool = sync.Pool{New: func() any { return new(SkbCtx) }}

// NewSkbCtx returns a context for pk, a packet sent (ingress false) or
// received (ingress true) by sock, which may be nil when there is no full
// socket (SocketUID then gives overflowuid and the cookie 0).
func NewSkbCtx(pk *stack.PacketBuffer, sock *SockState, ingress bool, clock ctx.Clock) *SkbCtx {
	c := skbPool.Get().(*SkbCtx)
	c.pk, c.sock, c.ingress, c.clock = pk, sock, ingress, clock
	return c
}

// Release returns c to the pool; c must not be used afterwards.
func (c *SkbCtx) Release() {
	// Reset by field: lin is large and is rewritten by linearize anyway.
	c.pk, c.sock, c.clock, c.base = nil, nil, nil, 0
	c.cb = [5]uint32{}
	c.priority, c.queueMapping, c.tcIndex, c.tstamp = 0, 0, 0, 0
	c.task.set = false
	c.parsed, c.pktV4, c.pktV6, c.sport, c.dport, c.transportProto = false, false, false, 0, 0, 0
	c.direct, c.linDone, c.linLink, c.linLen = false, false, 0, 0
	skbPool.Put(c)
}

// SetBase makes skb->data start n bytes after the network header (see base).
func (c *SkbCtx) SetBase(n int) { c.base = n }

// SetTask gives the context a current task (for bpf_get_current_pid_tgid and
// bpf_get_current_uid_gid): the task whose syscall led to the packet. Packets
// from softirq context have none, and Linux then returns whichever task was
// interrupted; here the helpers return -EINVAL.
func (c *SkbCtx) SetTask(tgid, pid, uid, gid uint32) {
	c.task.set, c.task.tgid, c.task.pid, c.task.uid, c.task.gid = true, tgid, pid, uid, gid
}

// BeforeProgram implements programCtx. cb is zero for each program
// (__bpf_prog_run_save_cb saves and restores the kernel's cb around each
// program, so the programs of an array do not share it); the linear head is
// built only for programs that read data/data_end.
func (c *SkbCtx) BeforeProgram(code *ebpf.Code) {
	c.cb = [5]uint32{}
	c.direct = code.DirectPacketAccess
}

// CurrentTask implements ctx.TaskInfo.
func (c *SkbCtx) CurrentTask() (tgid, pid, uid, gid uint32, ok bool) {
	return c.task.tgid, c.task.pid, c.task.uid, c.task.gid, c.task.set
}

// MonotonicNS implements ctx.Clock.
func (c *SkbCtx) MonotonicNS() uint64 { return c.clock.MonotonicNS() }

// BootNS implements ctx.Clock.
func (c *SkbCtx) BootNS() uint64 { return c.clock.BootNS() }

// SocketCookie implements ctx.SocketInfo (bpf_get_socket_cookie: 0 without
// skb->sk).
func (c *SkbCtx) SocketCookie() uint64 {
	if c.sock == nil {
		return 0
	}
	return c.sock.Cookie()
}

// SocketUID implements ctx.SocketInfo (bpf_get_socket_uid: sk_uid of a full
// socket).
func (c *SkbCtx) SocketUID() (uint32, bool) {
	if c.sock == nil {
		return 0, false
	}
	return c.sock.UID(), true
}

// pieces returns the link, network and transport headers.
func (c *SkbCtx) pieces() (link, net, tr []byte) {
	return c.pk.LinkHeader().Slice(), c.pk.NetworkHeader().Slice(), c.pk.TransportHeader().Slice()
}

// netLen is the packet's length from the network header on.
func (c *SkbCtx) netLen() int {
	_, n, t := c.pieces()
	return len(n) + len(t) + c.pk.Data().Size()
}

// length is skb->len: the packet from skb->data on.
func (c *SkbCtx) length() int { return max(c.netLen()-c.base, 0) }

// copyStream copies len(dst) bytes of the packet starting at start, counted
// from the network header (negative: into the link header). The packet is the
// buffer from the first header on, [virtio] [link] [network] [transport]
// [data], which the PacketBuffer keeps in order across its views; walking the
// views copies without allocating and without changing the buffer (PullUp
// would merge views).
func (c *SkbCtx) copyStream(dst []byte, start int) bool {
	pre := len(c.pk.VirtioNetHeader().Slice()) + len(c.pk.LinkHeader().Slice())
	views, off := c.pk.AsViewList()
	skip := off + pre + start
	for v := views.Front(); v != nil && len(dst) > 0; v = v.Next() {
		b := v.AsSlice()
		if skip >= len(b) {
			skip -= len(b)
			continue
		}
		n := copy(dst, b[skip:])
		dst = dst[n:]
		skip = 0
	}
	return len(dst) == 0
}

// readAt copies len(buf) bytes at off from the start of the network header
// (a negative off reaches back into the link header). It returns false if the
// bytes are not all in the packet.
func (c *SkbCtx) readAt(off int, buf []byte) bool {
	link := c.pk.LinkHeader().Slice()
	if off < -len(link) || off+len(buf) > c.netLen() {
		return false
	}
	return c.copyStream(buf, off)
}

// LoadPacket implements ebpf.PacketLoader (bpf_skb_load_helper_*,
// bpf_internal_load_pointer_neg_helper): off >= 0 is relative to skb->data,
// the network header; SKF_NET_OFF and SKF_LL_OFF are relative to the network
// and mac headers, and fail without a mac header.
func (c *SkbCtx) LoadPacket(off int32, buf []byte) bool {
	switch {
	case off >= 0:
		return c.readAt(int(off)+c.base, buf)
	case off >= skfNetOff:
		return c.readAt(int(off)-skfNetOff, buf)
	case off >= skfLLOff:
		link, _, _ := c.pieces()
		if len(link) == 0 {
			return false
		}
		return c.readAt(int(off)-skfLLOff-len(link), buf)
	}
	return false
}

// linearize builds the linear head: [link] network header, transport header
// and the start of the data, in one slice (a copy; the PacketBuffer is not
// changed). Only programs with DirectPacketAccess, and the header helpers, pay
// for it.
func (c *SkbCtx) linearize() {
	if c.linDone {
		return
	}
	c.linDone = true
	c.linLink = len(c.pk.LinkHeader().Slice())
	n := min(c.linLink+c.netLen(), linearCap)
	if c.copyStream(c.lin[:n], -c.linLink) {
		c.linLen = n
	} else {
		c.linLen = c.linLink
	}
}

// Packet implements ctx.Context: the linear head from the network header, for
// programs with direct packet access, else nil.
func (c *SkbCtx) Packet() []byte {
	if !c.direct {
		return nil
	}
	c.linearize()
	return c.lin[min(c.linLink+c.base, c.linLen):c.linLen]
}

// MACHeader implements ctx.SkbHeaders (skb_mac_header_was_set: only with a
// link header, which loopback and tun-like NICs of netstack do not have).
func (c *SkbCtx) MACHeader() ([]byte, bool) {
	c.linearize()
	if c.linLink == 0 {
		return nil, false
	}
	return c.lin[:c.linLen], true
}

// NetworkHeader implements ctx.SkbHeaders.
func (c *SkbCtx) NetworkHeader() ([]byte, bool) {
	c.linearize()
	if c.linLen == c.linLink {
		return nil, false
	}
	return c.lin[c.linLink:c.linLen], true
}

func (c *SkbCtx) parse() {
	if c.parsed {
		return
	}
	c.parsed = true
	net := c.pk.NetworkHeader().Slice()
	tr := c.pk.TransportHeader().Slice()
	if len(net) == 0 {
		return
	}
	switch net[0] >> 4 {
	case 4:
		if len(net) >= header4Len {
			c.pktV4 = true
			copy(c.src[:4], net[12:16])
			copy(c.dst[:4], net[16:20])
			c.transportProto = net[9]
		}
	case 6:
		if len(net) >= header6Len {
			c.pktV6 = true
			copy(c.src[:], net[8:24])
			copy(c.dst[:], net[24:40])
			c.transportProto = net[6]
		}
	}
	if len(tr) >= 4 && (c.transportProto == 6 || c.transportProto == 17) {
		c.sport = binary.BigEndian.Uint16(tr[0:])
		c.dport = binary.BigEndian.Uint16(tr[2:])
	}
}

const (
	header4Len = 20
	header6Len = 40
)

// endpoints returns the packet's addresses and ports as the socket sees them:
// local is the socket's own side (the source of what it sends, the
// destination of what it receives), remote the peer's. Linux reads these from
// the socket (skc_rcv_saddr, skc_daddr, skc_num, skc_dport): they are the
// same for a connected socket, and Linux gives 0 for the peer of an
// unconnected UDP socket where the packet has an address.
func (c *SkbCtx) endpoints() (local, remote *[16]byte, lport, rport uint16) {
	c.parse()
	if c.ingress {
		return &c.dst, &c.src, c.dport, c.sport
	}
	return &c.src, &c.dst, c.sport, c.dport
}

// v6words returns the four address words (little-endian loads of the raw
// bytes) a socket of the given family has for an address of the packet:
// IPv6 addresses as they are, IPv4 ones v4-mapped on an AF_INET6 socket, and
// zero otherwise (skc_v6_daddr of an AF_INET socket).
func (c *SkbCtx) v6words(a *[16]byte) (w [4]uint32) {
	switch {
	case c.pktV6:
		for i := range w {
			w[i] = binary.LittleEndian.Uint32(a[4*i:])
		}
	case c.pktV4 && c.sock != nil && c.sock.family == linux.AF_INET6:
		w[2] = binary.LittleEndian.Uint32([]byte{0, 0, 0xff, 0xff})
		w[3] = binary.LittleEndian.Uint32(a[:4])
	}
	return w
}

func (c *SkbCtx) v4word(a *[16]byte) uint32 {
	if !c.pktV4 {
		return 0
	}
	return binary.LittleEndian.Uint32(a[:4])
}

// socketSnapshot is the packet-visible bpf_sock of the skb's socket.
func (c *SkbCtx) socketSnapshot() (s SockCtx) {
	if c.sock == nil {
		return s
	}
	local, remote, lport, rport := c.endpoints()
	s.Family = uint32(c.sock.family)
	s.Type = uint32(c.sock.skType)
	s.Protocol = uint32(c.sock.protocol)
	s.SrcIP4, s.DstIP4 = c.v4word(local), c.v4word(remote)
	s.SrcIP6, s.DstIP6 = c.v6words(local), c.v6words(remote)
	s.SrcPort = uint32(lport)
	s.DstPort = uint32(bits.ReverseBytes16(rport))
	// sk_state is not tracked at the hook: report the state a socket that
	// sends and receives is in.
	if c.sock.skType == uint16(linux.SOCK_STREAM) {
		s.State = tcpEstablished
	} else {
		s.State = tcpClose
	}
	s.RxQueueMapping = 0xffffffff // no rx queue recorded (CONFIG_SOCK_RX_QUEUE_MAPPING unset gives -1)
	return s
}

// Socket states (include/net/tcp_states.h).
const (
	tcpEstablished = 1
	tcpClose       = 7
)

// LoadSock implements ctx.SockContext: a load through __sk_buff.sk. The
// socket's mark, priority and bound device are not visible to netstack's
// hooks (they live in the endpoint, whose lock the hook runs under) and read
// 0.
func (c *SkbCtx) LoadSock(f ctx.FieldID) uint64 {
	s := c.socketSnapshot()
	return s.Load(f)
}

// pktType maps tcpip.PacketType to PACKET_HOST (0), PACKET_BROADCAST (1),
// PACKET_MULTICAST (2), PACKET_OTHERHOST (3). A packet being sent keeps the
// PACKET_HOST (0) of a freshly allocated skb, as at ip_finish_output.
func pktType(t tcpip.PacketType, ingress bool) uint32 {
	if !ingress {
		return 0
	}
	switch t {
	case tcpip.PacketBroadcast:
		return 1
	case tcpip.PacketMulticast:
		return 2
	case tcpip.PacketOtherHost:
		return 3
	}
	return 0
}

// Load implements ctx.Context. Per field, the Linux rule
// (bpf_convert_ctx_access) and, where netstack lacks the information, the
// value Linux gives when it does not exist:
//
//	len, protocol (the ethertype as the two bytes of skb->protocol, read as a
//	little-endian halfword), mark, priority, queue_mapping, cb, data,
//	data_end: as Linux.
//	pkt_type: PACKET_HOST for what is sent, the received type otherwise.
//	vlan_present, vlan_tci, vlan_proto, tc_index, tc_classid, napi_id,
//	tstamp, tstamp_type, hwtstamp, wire_len, gso_segs: 0 (no VLAN tag, no
//	NAPI, no timestamp, not segmented).
//	ifindex: the NIC the packet is handled on; ingress_ifindex: the NIC it
//	arrived on (0 for what is sent: skb_iif is unset on locally generated
//	skbs).
//	hash: skb->hash as netstack set it (0 when none, as Linux's raw field).
//	gso_size: the GSO MSS the packet carries, or 0.
//	family, remote_ip4, local_ip4, remote_ip6, local_ip6, remote_port,
//	local_port: loads through skb->sk, see endpoints.
//	sk: 1 (non-NULL) when there is a full socket, else NULL.
func (c *SkbCtx) Load(f ctx.FieldID) uint64 {
	switch f {
	case ctx.SkbLen:
		return uint64(c.length())
	case ctx.SkbPktType:
		return uint64(pktType(c.pk.PktType, c.ingress))
	case ctx.SkbMark:
		return uint64(c.pk.Mark)
	case ctx.SkbQueueMapping:
		return uint64(c.queueMapping)
	case ctx.SkbProtocol:
		return uint64(bits.ReverseBytes16(uint16(c.pk.NetworkProtocolNumber)))
	case ctx.SkbPriority:
		return uint64(c.priority)
	case ctx.SkbIngressIfindex:
		if c.ingress {
			return uint64(c.pk.InputNICID)
		}
		return 0
	case ctx.SkbIfindex:
		if c.pk.NICID != 0 {
			return uint64(c.pk.NICID)
		}
		if c.ingress {
			return uint64(c.pk.InputNICID)
		}
		return 0
	case ctx.SkbTCIndex:
		return uint64(c.tcIndex)
	case ctx.SkbCB0, ctx.SkbCB1, ctx.SkbCB2, ctx.SkbCB3, ctx.SkbCB4:
		return uint64(c.cb[f-ctx.SkbCB0])
	case ctx.SkbCB01:
		return uint64(c.cb[0]) | uint64(c.cb[1])<<32
	case ctx.SkbCB23:
		return uint64(c.cb[2]) | uint64(c.cb[3])<<32
	case ctx.SkbHash:
		return uint64(c.pk.Hash)
	case ctx.SkbData, ctx.SkbDataMeta:
		return 0
	case ctx.SkbDataEnd:
		return uint64(c.linLen - c.linLink)
	case ctx.SkbTstamp:
		return c.tstamp
	case ctx.SkbGSOSize:
		return uint64(c.pk.GSOOptions.MSS)
	case ctx.SkbSk:
		if c.sock != nil {
			return 1
		}
		return 0
	case ctx.SkbFamily, ctx.SkbRemoteIP4, ctx.SkbLocalIP4, ctx.SkbRemotePort, ctx.SkbLocalPort,
		ctx.SkbRemoteIP6_0, ctx.SkbRemoteIP6_1, ctx.SkbRemoteIP6_2, ctx.SkbRemoteIP6_3,
		ctx.SkbLocalIP6_0, ctx.SkbLocalIP6_1, ctx.SkbLocalIP6_2, ctx.SkbLocalIP6_3:
		return c.loadViaSock(f)
	}
	// vlan_*, tc_classid, napi_id, wire_len, gso_segs, tstamp_type, hwtstamp.
	return 0
}

// loadViaSock is a load through skb->sk (family, addresses and ports).
func (c *SkbCtx) loadViaSock(f ctx.FieldID) uint64 {
	if c.sock == nil {
		return 0
	}
	local, remote, lport, rport := c.endpoints()
	switch f {
	case ctx.SkbFamily:
		return uint64(c.sock.family)
	case ctx.SkbRemoteIP4:
		return uint64(c.v4word(remote))
	case ctx.SkbLocalIP4:
		return uint64(c.v4word(local))
	case ctx.SkbRemotePort:
		// skc_dport (network order) shifted into the high half.
		return uint64(uint32(bits.ReverseBytes16(rport)) << 16)
	case ctx.SkbLocalPort:
		return uint64(lport) // skc_num, host order
	}
	if f >= ctx.SkbRemoteIP6_0 && f <= ctx.SkbRemoteIP6_3 {
		w := c.v6words(remote)
		return uint64(w[f-ctx.SkbRemoteIP6_0])
	}
	w := c.v6words(local)
	return uint64(w[f-ctx.SkbLocalIP6_0])
}

// Store implements ctx.Context for the writable fields: mark (the packet's
// mark), and priority, queue_mapping (values >= NO_QUEUE_MAPPING are ignored),
// tc_index, cb and tstamp, which Linux stores in the skb and are visible to
// later programs of the run only.
func (c *SkbCtx) Store(f ctx.FieldID, v uint64) bool {
	switch f {
	case ctx.SkbMark:
		c.pk.Mark = uint32(v)
	case ctx.SkbPriority:
		c.priority = uint32(v)
	case ctx.SkbQueueMapping:
		if v < 0xffff {
			c.queueMapping = uint32(v)
		}
	case ctx.SkbTCIndex:
		c.tcIndex = uint32(v)
	case ctx.SkbCB0, ctx.SkbCB1, ctx.SkbCB2, ctx.SkbCB3, ctx.SkbCB4:
		c.cb[f-ctx.SkbCB0] = uint32(v)
	case ctx.SkbCB01:
		c.cb[0], c.cb[1] = uint32(v), uint32(v>>32)
	case ctx.SkbCB23:
		c.cb[2], c.cb[3] = uint32(v), uint32(v>>32)
	case ctx.SkbTstamp:
		c.tstamp = v
	default:
		return false
	}
	return true
}

var (
	_ ctx.Context       = (*SkbCtx)(nil)
	_ ctx.SockContext   = (*SkbCtx)(nil)
	_ ctx.SocketInfo    = (*SkbCtx)(nil)
	_ ctx.TaskInfo      = (*SkbCtx)(nil)
	_ ctx.Clock         = (*SkbCtx)(nil)
	_ ctx.SkbHeaders    = (*SkbCtx)(nil)
	_ ebpf.PacketLoader = (*SkbCtx)(nil)
)
