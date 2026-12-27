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
	"bytes"
	"encoding/binary"
	"math/bits"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

var (
	addrA = [4]byte{10, 0, 0, 1}
	addrB = [4]byte{192, 168, 7, 9}
)

func le32(b [4]byte) uint64 { return uint64(binary.LittleEndian.Uint32(b[:])) }

func tcpSock() *SockState {
	return NewSockState(owner{1, 2}, 1000, nil, linux.AF_INET, int(linux.SOCK_STREAM), 6)
}

// Every __sk_buff field the ctx table gives an id for, for a packet received
// by an AF_INET TCP socket (local = destination).
func TestSkbCtxFieldsIngress(t *testing.T) {
	payload := []byte("hello world")
	pk := ipv4TCP(addrA, addrB, 1234, 80, payload, false)
	pk.Mark = 0x77
	pk.InputNICID = 3
	pk.NICID = 3
	pk.PktType = tcpip.PacketMulticast
	pk.Hash = 0xabcdef
	cx := NewSkbCtx(pk, tcpSock(), true, testClock{})
	defer cx.Release()

	want := map[ctx.FieldID]uint64{
		ctx.SkbLen:            uint64(40 + len(payload)),
		ctx.SkbPktType:        2, // PACKET_MULTICAST
		ctx.SkbMark:           0x77,
		ctx.SkbQueueMapping:   0,
		ctx.SkbProtocol:       uint64(bits.ReverseBytes16(uint16(header.IPv4ProtocolNumber))), // htons(ETH_P_IP) read as a LE halfword
		ctx.SkbVlanPresent:    0,
		ctx.SkbVlanTCI:        0,
		ctx.SkbVlanProto:      0,
		ctx.SkbPriority:       0,
		ctx.SkbIngressIfindex: 3,
		ctx.SkbIfindex:        3,
		ctx.SkbTCIndex:        0,
		ctx.SkbHash:           0xabcdef,
		ctx.SkbTCClassid:      0,
		ctx.SkbData:           0,
		ctx.SkbDataEnd:        0, // not linearized: no direct access program ran
		ctx.SkbNapiID:         0,
		ctx.SkbFamily:         linux.AF_INET,
		// Ingress: local is the destination, remote the source; the words are
		// the network-order bytes read little-endian.
		ctx.SkbRemoteIP4:  le32(addrA),
		ctx.SkbLocalIP4:   le32(addrB),
		ctx.SkbRemotePort: uint64(uint32(bits.ReverseBytes16(1234)) << 16),
		ctx.SkbLocalPort:  80,
		ctx.SkbDataMeta:   0,
		ctx.SkbTstamp:     0,
		ctx.SkbWireLen:    0,
		ctx.SkbGSOSegs:    0,
		ctx.SkbSk:         1,
		ctx.SkbGSOSize:    0,
		ctx.SkbTstampType: 0,
		ctx.SkbHwtstamp:   0,
	}
	for _, id := range []ctx.FieldID{ctx.SkbRemoteIP6_0, ctx.SkbRemoteIP6_1, ctx.SkbRemoteIP6_2, ctx.SkbRemoteIP6_3,
		ctx.SkbLocalIP6_0, ctx.SkbLocalIP6_1, ctx.SkbLocalIP6_2, ctx.SkbLocalIP6_3,
		ctx.SkbCB0, ctx.SkbCB1, ctx.SkbCB2, ctx.SkbCB3, ctx.SkbCB4, ctx.SkbCB01, ctx.SkbCB23} {
		want[id] = 0 // an AF_INET socket has no v6 addresses; cb starts zero
	}
	// Make sure the table is covered: every id of the skb ctx has a want.
	for id := ctx.SkbLen; id <= ctx.SkbHwtstamp; id++ {
		if _, ok := want[id]; !ok {
			t.Errorf("field id %d has no expectation", id)
			continue
		}
		if got := cx.Load(id); got != want[id] {
			t.Errorf("Load(%d) = %#x, want %#x", id, got, want[id])
		}
	}
}

func TestSkbCtxFieldsEgress(t *testing.T) {
	pk := ipv4TCP(addrA, addrB, 1234, 80, []byte("x"), true)
	pk.PktType = tcpip.PacketOutgoing
	pk.NICID = 2
	pk.InputNICID = 9 // never set for what is sent; must not leak
	pk.GSOOptions.MSS = 1400
	cx := NewSkbCtx(pk, tcpSock(), false, testClock{})
	defer cx.Release()
	checks := map[ctx.FieldID]uint64{
		ctx.SkbLen:            41,
		ctx.SkbPktType:        0,
		ctx.SkbIngressIfindex: 0,
		ctx.SkbIfindex:        2,
		ctx.SkbRemoteIP4:      le32(addrB),
		ctx.SkbLocalIP4:       le32(addrA),
		ctx.SkbRemotePort:     uint64(uint32(bits.ReverseBytes16(80)) << 16),
		ctx.SkbLocalPort:      1234,
		ctx.SkbGSOSize:        1400,
	}
	for id, w := range checks {
		if got := cx.Load(id); got != w {
			t.Errorf("Load(%d) = %#x, want %#x", id, got, w)
		}
	}
}

func TestSkbCtxIPv6(t *testing.T) {
	var a, b [16]byte
	a[0], a[15] = 0x20, 1
	b[0], b[15] = 0x30, 2
	pk := ipv6UDP(a, b, 5000, 53, []byte("q"))
	s := NewSockState(owner{}, 0, nil, linux.AF_INET6, int(linux.SOCK_DGRAM), 17)
	cx := NewSkbCtx(pk, s, true, testClock{})
	defer cx.Release()
	if got := cx.Load(ctx.SkbFamily); got != linux.AF_INET6 {
		t.Errorf("family %d", got)
	}
	if got := cx.Load(ctx.SkbLen); got != 40+8+1 {
		t.Errorf("len %d", got)
	}
	for i := 0; i < 4; i++ {
		wantRemote := uint64(binary.LittleEndian.Uint32(a[4*i:]))
		wantLocal := uint64(binary.LittleEndian.Uint32(b[4*i:]))
		if got := cx.Load(ctx.SkbRemoteIP6_0 + ctx.FieldID(i)); got != wantRemote {
			t.Errorf("remote_ip6[%d] = %#x, want %#x", i, got, wantRemote)
		}
		if got := cx.Load(ctx.SkbLocalIP6_0 + ctx.FieldID(i)); got != wantLocal {
			t.Errorf("local_ip6[%d] = %#x, want %#x", i, got, wantLocal)
		}
	}
	if cx.Load(ctx.SkbRemoteIP4) != 0 || cx.Load(ctx.SkbLocalIP4) != 0 {
		t.Error("an IPv6 packet has no ip4 addresses")
	}
	if got := cx.Load(ctx.SkbProtocol); got != uint64(bits.ReverseBytes16(uint16(header.IPv6ProtocolNumber))) {
		t.Errorf("protocol %#x", got)
	}
}

// An IPv4 packet on an AF_INET6 socket shows v4-mapped v6 addresses
// (skc_v6_daddr of a mapped connection) and the v4 ones.
func TestSkbCtxMappedAddresses(t *testing.T) {
	pk := ipv4TCP(addrA, addrB, 1, 2, nil, false)
	s := NewSockState(owner{}, 0, nil, linux.AF_INET6, int(linux.SOCK_STREAM), 6)
	cx := NewSkbCtx(pk, s, true, testClock{})
	defer cx.Release()
	if got := cx.Load(ctx.SkbRemoteIP6_2); got != uint64(binary.LittleEndian.Uint32([]byte{0, 0, 0xff, 0xff})) {
		t.Errorf("remote_ip6[2] = %#x, want the ffff of a mapped address", got)
	}
	if got := cx.Load(ctx.SkbRemoteIP6_3); got != le32(addrA) {
		t.Errorf("remote_ip6[3] = %#x, want %#x", got, le32(addrA))
	}
	if cx.Load(ctx.SkbRemoteIP4) != le32(addrA) {
		t.Error("remote_ip4 of a mapped connection")
	}
}

// Without a full socket the socket-derived fields are 0, sk is NULL, the uid
// is overflowuid (the helper's job) and the cookie is 0.
func TestSkbCtxNoSocket(t *testing.T) {
	pk := ipv4TCP(addrA, addrB, 1234, 80, nil, true)
	cx := NewSkbCtx(pk, nil, false, testClock{})
	defer cx.Release()
	for _, id := range []ctx.FieldID{ctx.SkbFamily, ctx.SkbRemoteIP4, ctx.SkbLocalIP4, ctx.SkbRemotePort, ctx.SkbLocalPort, ctx.SkbSk, ctx.SkbRemoteIP6_3} {
		if got := cx.Load(id); got != 0 {
			t.Errorf("Load(%d) = %#x without a socket", id, got)
		}
	}
	if _, ok := cx.SocketUID(); ok {
		t.Error("SocketUID ok without a socket (the helper must give overflowuid)")
	}
	if cx.SocketCookie() != 0 {
		t.Error("cookie without a socket")
	}
}

func TestSkbCtxSocketInfoAndSock(t *testing.T) {
	s := tcpSock()
	pk := ipv4TCP(addrA, addrB, 1234, 80, nil, true)
	cx := NewSkbCtx(pk, s, false, testClock{})
	defer cx.Release()
	if uid, ok := cx.SocketUID(); !ok || uid != 1000 {
		t.Errorf("SocketUID = %d %v", uid, ok)
	}
	s.SetUID(4242) // fchown
	if uid, _ := cx.SocketUID(); uid != 4242 {
		t.Errorf("SocketUID after fchown = %d, want 4242", uid)
	}
	if c := cx.SocketCookie(); c == 0 || c != s.Cookie() {
		t.Errorf("SocketCookie = %d, state cookie %d", c, s.Cookie())
	}
	// Loads through skb->sk (bpf_sock).
	checks := map[ctx.FieldID]uint64{
		ctx.SockFamily:         linux.AF_INET,
		ctx.SockType:           uint64(linux.SOCK_STREAM),
		ctx.SockProtocol:       6,
		ctx.SockSrcIP4:         le32(addrA),
		ctx.SockDstIP4:         le32(addrB),
		ctx.SockSrcPort:        1234,
		ctx.SockDstPort:        uint64(bits.ReverseBytes16(80)),
		ctx.SockState:          tcpEstablished,
		ctx.SockRxQueueMapping: 0xffffffff,
	}
	for id, w := range checks {
		if got := cx.LoadSock(id); got != w {
			t.Errorf("LoadSock(%d) = %#x, want %#x", id, got, w)
		}
	}
}

func TestSkbCtxStores(t *testing.T) {
	pk := ipv4TCP(addrA, addrB, 1234, 80, nil, true)
	cx := NewSkbCtx(pk, tcpSock(), false, testClock{})
	defer cx.Release()
	cx.BeforeProgram(&ebpf.Code{})
	for _, st := range []struct {
		id ctx.FieldID
		v  uint64
	}{
		{ctx.SkbMark, 0x1234}, {ctx.SkbPriority, 7}, {ctx.SkbQueueMapping, 3}, {ctx.SkbTCIndex, 5},
		{ctx.SkbCB0, 11}, {ctx.SkbCB4, 15}, {ctx.SkbTstamp, 99},
	} {
		if !cx.Store(st.id, st.v) {
			t.Errorf("Store(%d) refused", st.id)
		}
		if got := cx.Load(st.id); got != st.v {
			t.Errorf("Load(%d) after Store = %d, want %d", st.id, got, st.v)
		}
	}
	if pk.Mark != 0x1234 {
		t.Errorf("packet mark %#x: a program's mark write must reach the packet", pk.Mark)
	}
	cx.Store(ctx.SkbQueueMapping, 0xffff) // NO_QUEUE_MAPPING: ignored
	if cx.Load(ctx.SkbQueueMapping) != 3 {
		t.Error("queue_mapping accepted NO_QUEUE_MAPPING")
	}
	// Wide cb accesses cover two words.
	cx.Store(ctx.SkbCB01, 0xaaaaaaaa_bbbbbbbb)
	cx.Store(ctx.SkbCB23, 0x11111111_22222222)
	if cx.Load(ctx.SkbCB0) != 0xbbbbbbbb || cx.Load(ctx.SkbCB1) != 0xaaaaaaaa || cx.Load(ctx.SkbCB2) != 0x22222222 || cx.Load(ctx.SkbCB3) != 0x11111111 {
		t.Error("wide cb stores landed in the wrong words")
	}
	if cx.Load(ctx.SkbCB01) != 0xaaaaaaaa_bbbbbbbb || cx.Load(ctx.SkbCB23) != 0x11111111_22222222 {
		t.Error("wide cb loads")
	}
	if cx.Store(ctx.SkbLen, 1) {
		t.Error("len is read-only")
	}
	// cb is scratch of one program, not shared with the next.
	cx.BeforeProgram(&ebpf.Code{})
	if cx.Load(ctx.SkbCB0) != 0 || cx.Load(ctx.SkbCB4) != 0 {
		t.Error("cb survived into the next program")
	}
}

func TestSkbCtxPacketLoader(t *testing.T) {
	payload := bytes.Repeat([]byte{0xAB}, 100)
	pk := ipv4TCP(addrA, addrB, 1234, 80, payload, true)
	cx := NewSkbCtx(pk, tcpSock(), false, testClock{})
	defer cx.Release()
	buf := make([]byte, 4)
	// Offsets are from the network header.
	if !cx.LoadPacket(12, buf) || !bytes.Equal(buf, addrA[:]) {
		t.Errorf("LD_ABS of the source address: %v", buf)
	}
	// Across the header/payload boundary and in the payload.
	if !cx.LoadPacket(38, buf) || buf[2] != 0xAB || buf[3] != 0xAB {
		t.Errorf("LD_ABS across the payload start: %v", buf)
	}
	if !cx.LoadPacket(60, buf) || !bytes.Equal(buf, []byte{0xAB, 0xAB, 0xAB, 0xAB}) {
		t.Errorf("LD_ABS in the payload: %v", buf)
	}
	// SKF_NET_OFF is the same base here.
	if !cx.LoadPacket(skfNetOff+16, buf) || !bytes.Equal(buf, addrB[:]) {
		t.Errorf("SKF_NET_OFF+16: %v", buf)
	}
	// Past the end, and the mac header without one.
	if cx.LoadPacket(138, buf) {
		t.Error("read past the end succeeded")
	}
	if cx.LoadPacket(skfLLOff, buf) {
		t.Error("SKF_LL_OFF without a mac header succeeded")
	}
	if cx.LoadPacket(-5, buf) {
		t.Error("a negative offset below SKF_LL_OFF's range")
	}
}

// A program with LD_ABS runs through ebpf.Run over the packet's pieces.
func TestSkbCtxLdAbsProgram(t *testing.T) {
	pk := ipv4TCP(addrA, addrB, 1234, 80, []byte("payload!"), false)
	ldabs := mk(ebpf.ClassLD|ebpf.ModeABS|ebpf.SizeB, 0, 0, 0, 9) // ip protocol
	prog := program(linux.BPF_PROG_TYPE_CGROUP_SKB, false,
		mk(ebpf.ClassALU64|ebpf.OpMOV|ebpf.SrcX, 6, 1, 0, 0), ldabs, exit())
	cx := NewSkbCtx(pk, tcpSock(), true, testClock{})
	defer cx.Release()
	cx.BeforeProgram(prog.Code())
	got, err := ebpf.Run(prog.Code(), cx, ebpf.NewCPUSlots(1))
	if err != nil || got != 6 {
		t.Errorf("LD_ABS ip protocol = %d, %v; want 6", got, err)
	}
}

func TestSkbCtxLinearHead(t *testing.T) {
	payload := bytes.Repeat([]byte{0xCD}, 3000)
	pk := ipv4TCP(addrA, addrB, 1234, 80, payload, true)
	cx := NewSkbCtx(pk, tcpSock(), false, testClock{})
	defer cx.Release()

	// A program without direct access gets no packet region.
	cx.BeforeProgram(&ebpf.Code{})
	if cx.Packet() != nil {
		t.Error("Packet() without DirectPacketAccess")
	}
	// With it: the network header on, capped, and data_end follows.
	cx.BeforeProgram(&ebpf.Code{DirectPacketAccess: true})
	p := cx.Packet()
	if len(p) != linearCap {
		t.Fatalf("linear head %d bytes, want the cap %d", len(p), linearCap)
	}
	if p[0] != 0x45 || !bytes.Equal(p[12:16], addrA[:]) || binary.BigEndian.Uint16(p[20:]) != 1234 || p[40] != 0xCD {
		t.Errorf("linear head content wrong: %x", p[:48])
	}
	if cx.Load(ctx.SkbDataEnd) != linearCap || cx.Load(ctx.SkbData) != 0 {
		t.Errorf("data %d data_end %d", cx.Load(ctx.SkbData), cx.Load(ctx.SkbDataEnd))
	}
	// len stays the whole packet.
	if cx.Load(ctx.SkbLen) != 40+3000 {
		t.Errorf("len %d", cx.Load(ctx.SkbLen))
	}
	// The PacketBuffer is not changed by linearizing.
	if pk.Data().Size() != 3000 {
		t.Errorf("payload size %d", pk.Data().Size())
	}
	// SkbHeaders.
	if n, ok := cx.NetworkHeader(); !ok || len(n) != linearCap || n[0] != 0x45 {
		t.Errorf("NetworkHeader: %d %v", len(n), ok)
	}
	if _, ok := cx.MACHeader(); ok {
		t.Error("MACHeader without a link header")
	}
}

func TestSkbCtxMACHeader(t *testing.T) {
	pk := ipv4TCP(addrA, addrB, 1234, 80, []byte("x"), true)
	copy(pk.LinkHeader().Push(14), []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 8, 0})
	cx := NewSkbCtx(pk, tcpSock(), false, testClock{})
	defer cx.Release()
	m, ok := cx.MACHeader()
	if !ok || len(m) != 14+41 || m[0] != 1 || m[14] != 0x45 {
		t.Errorf("MACHeader: %d %v", len(m), ok)
	}
	n, ok := cx.NetworkHeader()
	if !ok || len(n) != 41 || n[0] != 0x45 {
		t.Errorf("NetworkHeader: %d %v", len(n), ok)
	}
	buf := make([]byte, 2)
	if !cx.LoadPacket(skfLLOff+12, buf) || buf[0] != 8 || buf[1] != 0 {
		t.Errorf("SKF_LL_OFF+12: %v", buf)
	}
	if cx.Load(ctx.SkbLen) != 41 {
		t.Errorf("len %d: the mac header is before skb->data", cx.Load(ctx.SkbLen))
	}
}

func TestSkbCtxTaskAndClock(t *testing.T) {
	cx := NewSkbCtx(ipv4TCP(addrA, addrB, 1, 2, nil, true), nil, false, testClock{})
	defer cx.Release()
	if _, _, _, _, ok := cx.CurrentTask(); ok {
		t.Error("a softirq packet has no current task")
	}
	cx.SetTask(10, 11, 12, 13)
	if tg, p, u, g, ok := cx.CurrentTask(); !ok || tg != 10 || p != 11 || u != 12 || g != 13 {
		t.Error("CurrentTask after SetTask")
	}
	if cx.MonotonicNS() != 1000 || cx.BootNS() != 2000 {
		t.Error("clock")
	}
}
