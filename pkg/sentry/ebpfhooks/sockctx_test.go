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
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
)

func TestSockCtxFields(t *testing.T) {
	c := &SockCtx{
		BoundDevIf: 1, Family: 2, Type: 3, Protocol: 4, Mark: 5, Priority: 6,
		SrcIP4: 7, SrcIP6: [4]uint32{8, 9, 10, 11}, SrcPort: 12, DstPort: 13,
		DstIP4: 14, DstIP6: [4]uint32{15, 16, 17, 18}, State: 19, RxQueueMapping: 20,
	}
	want := map[ctx.FieldID]uint64{
		ctx.SockBoundDevIf: 1, ctx.SockFamily: 2, ctx.SockType: 3, ctx.SockProtocol: 4, ctx.SockMark: 5,
		ctx.SockPriority: 6, ctx.SockSrcIP4: 7, ctx.SockSrcIP6_0: 8, ctx.SockSrcIP6_1: 9, ctx.SockSrcIP6_2: 10,
		ctx.SockSrcIP6_3: 11, ctx.SockSrcPort: 12, ctx.SockDstPort: 13, ctx.SockDstIP4: 14, ctx.SockDstIP6_0: 15,
		ctx.SockDstIP6_1: 16, ctx.SockDstIP6_2: 17, ctx.SockDstIP6_3: 18, ctx.SockState: 19, ctx.SockRxQueueMapping: 20,
	}
	for id := ctx.SockBoundDevIf; id <= ctx.SockRxQueueMapping; id++ {
		if got := c.Load(id); got != want[id] {
			t.Errorf("Load(%d) = %d, want %d", id, got, want[id])
		}
		if got := c.LoadSock(id); got != want[id] {
			t.Errorf("LoadSock(%d) = %d, want %d", id, got, want[id])
		}
	}
	for _, id := range []ctx.FieldID{ctx.SockBoundDevIf, ctx.SockMark, ctx.SockPriority} {
		if !c.Store(id, 99) || c.Load(id) != 99 {
			t.Errorf("Store(%d)", id)
		}
	}
	if c.Store(ctx.SockFamily, 1) {
		t.Error("family is read-only")
	}
	if c.Packet() != nil {
		t.Error("a socket has no packet")
	}
	if uid, ok := c.SocketUID(); ok || c.SocketCookie() != 0 {
		t.Errorf("no socket: uid %d %v cookie %d", uid, ok, c.SocketCookie())
	}
	c.Sock = tcpSock()
	if uid, ok := c.SocketUID(); !ok || uid != 1000 || c.SocketCookie() == 0 {
		t.Errorf("socket: uid %d %v cookie %d", uid, ok, c.SocketCookie())
	}
}

func TestSockAddrCtx(t *testing.T) {
	c := &SockAddrCtx{
		UserFamily: 2, UserIP4: 0x0100007f, UserIP6: [4]uint32{1, 2, 3, 4}, UserPort: 0x5000,
		Family: 2, Type: 1, Protocol: 6, MsgSrcIP4: 9, MsgSrcIP6: [4]uint32{5, 6, 7, 8},
	}
	c.Sk.Family = 10
	c.SetClock(testClock{})
	loads := map[ctx.FieldID]uint64{
		ctx.SockAddrUserFamily: 2, ctx.SockAddrUserIP4: 0x0100007f,
		ctx.SockAddrUserIP6_0: 1, ctx.SockAddrUserIP6_1: 2, ctx.SockAddrUserIP6_2: 3, ctx.SockAddrUserIP6_3: 4,
		ctx.SockAddrUserIP6_01: 1 | 2<<32, ctx.SockAddrUserIP6_23: 3 | 4<<32,
		ctx.SockAddrUserPort: 0x5000, ctx.SockAddrFamily: 2, ctx.SockAddrType: 1, ctx.SockAddrProtocol: 6,
		ctx.SockAddrMsgSrcIP4:   9,
		ctx.SockAddrMsgSrcIP6_0: 5, ctx.SockAddrMsgSrcIP6_1: 6, ctx.SockAddrMsgSrcIP6_2: 7, ctx.SockAddrMsgSrcIP6_3: 8,
		ctx.SockAddrMsgSrcIP6_12: 6 | 7<<32, ctx.SockAddrSk: 1,
	}
	for id := ctx.SockAddrUserFamily; id <= ctx.SockAddrSk; id++ {
		w, ok := loads[id]
		if !ok {
			t.Errorf("no expectation for field %d", id)
			continue
		}
		if got := c.Load(id); got != w {
			t.Errorf("Load(%d) = %#x, want %#x", id, got, w)
		}
	}
	if c.LoadSock(ctx.SockFamily) != 10 {
		t.Error("sk loads go to the socket")
	}
	// Stores: the port keeps 16 bits, wide stores write two words.
	c.Store(ctx.SockAddrUserPort, 0xdead1234)
	if c.UserPort != 0x1234 {
		t.Errorf("user_port %#x after a 32-bit store, want the low 16 bits", c.UserPort)
	}
	c.Store(ctx.SockAddrUserIP6_01, 0xaaaaaaaa_bbbbbbbb)
	c.Store(ctx.SockAddrMsgSrcIP6_12, 0x11111111_22222222)
	if c.UserIP6[0] != 0xbbbbbbbb || c.UserIP6[1] != 0xaaaaaaaa || c.MsgSrcIP6[1] != 0x22222222 || c.MsgSrcIP6[2] != 0x11111111 {
		t.Errorf("wide stores: %x %x", c.UserIP6, c.MsgSrcIP6)
	}
	c.Store(ctx.SockAddrUserIP4, 5)
	c.Store(ctx.SockAddrMsgSrcIP4, 6)
	if c.UserIP4 != 5 || c.MsgSrcIP4 != 6 {
		t.Error("ip4 stores")
	}
	for _, id := range []ctx.FieldID{ctx.SockAddrUserFamily, ctx.SockAddrFamily, ctx.SockAddrType, ctx.SockAddrProtocol, ctx.SockAddrSk} {
		if c.Store(id, 1) {
			t.Errorf("field %d is read-only", id)
		}
	}
	if c.MonotonicNS() != 1000 || c.BootNS() != 2000 {
		t.Error("clock")
	}
}

func TestSockoptCtx(t *testing.T) {
	c := &SockoptCtx{Level: 1, Optname: 2, Optlen: 4, Optval: []byte{1, 2, 3, 4}}
	c.Sk.Family = 2
	checks := map[ctx.FieldID]uint64{
		ctx.SockoptSk: 1, ctx.SockoptOptval: 0, ctx.SockoptOptvalEnd: 4,
		ctx.SockoptLevel: 1, ctx.SockoptOptname: 2, ctx.SockoptOptlen: 4, ctx.SockoptRetval: 0,
	}
	for id := ctx.SockoptSk; id <= ctx.SockoptRetval; id++ {
		if got := c.Load(id); got != checks[id] {
			t.Errorf("Load(%d) = %d, want %d", id, got, checks[id])
		}
	}
	// The buffer is exposed only to programs that use it.
	c.BeforeProgram(&ebpf.Code{})
	if c.Packet() != nil {
		t.Error("optval exposed to a program that does not use it")
	}
	c.BeforeProgram(&ebpf.Code{UsesOptval: true})
	if p := c.Packet(); len(p) != 4 || &p[0] != &c.Optval[0] {
		t.Error("Packet() is not the option buffer")
	}
	// Stores are accepted as Linux does; the caller validates optlen.
	for _, id := range []ctx.FieldID{ctx.SockoptLevel, ctx.SockoptOptname, ctx.SockoptOptlen, ctx.SockoptRetval} {
		if !c.Store(id, 0xffffffff) {
			t.Errorf("Store(%d) refused", id)
		}
	}
	if c.Optlen != -1 || c.Level != -1 || c.Retval() != -1 {
		t.Errorf("stores: optlen %d level %d retval %d", c.Optlen, c.Level, c.Retval())
	}
	if c.Load(ctx.SockoptOptlen) != 0xffffffff {
		t.Error("optlen -1 reads as 0xffffffff")
	}
	for _, id := range []ctx.FieldID{ctx.SockoptSk, ctx.SockoptOptval, ctx.SockoptOptvalEnd} {
		if c.Store(id, 1) {
			t.Errorf("field %d is read-only", id)
		}
	}
	if c.LoadSock(ctx.SockFamily) != 2 {
		t.Error("sk loads go to the socket")
	}
}

func TestBPFRetSetCNMatchesRunner(t *testing.T) {
	// BPF_RET_SET_CN is bit 0 of the flags: ret >> 1.
	v := newTestRunner().RunCgroup(ebpf.CGROUP_INET_EGRESS,
		fakeCgroup{ebpf.CGROUP_INET_EGRESS: {program(linux.BPF_PROG_TYPE_CGROUP_SKB, false, mov64i(0, 3), exit())}}, &SockCtx{}, 0)
	if v.Flags&BPFRetSetCN == 0 {
		t.Errorf("flags %d", v.Flags)
	}
}
