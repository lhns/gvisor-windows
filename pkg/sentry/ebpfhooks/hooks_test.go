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
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func newHooks() *Hooks { return NewHooks(newTestRunner()) }

func sockIn(cg Cgroup) *SockState {
	return NewSockState(owner{1, 2}, 1000, cg, linux.AF_INET, int(linux.SOCK_STREAM), 6)
}

func TestHooksEgressVerdicts(t *testing.T) {
	h := newHooks()
	pk := ipv4TCP(addrA, addrB, 1234, 80, []byte("data"), true)
	for _, tc := range []struct {
		name  string
		progs []*ebpf.Program
		want  bool
	}{
		{"no program", nil, true},
		{"allow", []*ebpf.Program{ret(1)}, true},
		{"allow+cn", []*ebpf.Program{ret(3)}, true},
		{"deny", []*ebpf.Program{ret(0)}, false},
		{"deny+cn", []*ebpf.Program{ret(2)}, false},
		{"second denies", []*ebpf.Program{ret(1), ret(0)}, false},
	} {
		cg := fakeCgroup{ebpf.CGROUP_INET_EGRESS: tc.progs}
		if got := h.CgroupSkbEgress(sockIn(cg), pk); got != tc.want {
			t.Errorf("%s: egress allowed = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestHooksIngressVerdicts(t *testing.T) {
	h := newHooks()
	pk := ipv4TCP(addrA, addrB, 1234, 80, []byte("data"), false)
	cg := fakeCgroup{ebpf.CGROUP_INET_INGRESS: {ret(0)}}
	if h.CgroupSkbIngress(sockIn(cg), pk) {
		t.Error("ingress deny let the packet through")
	}
	cg = fakeCgroup{ebpf.CGROUP_INET_INGRESS: {ret(1)}}
	if !h.CgroupSkbIngress(sockIn(cg), pk) {
		t.Error("ingress allow dropped the packet")
	}
	// The egress array is not consulted on ingress and vice versa.
	cg = fakeCgroup{ebpf.CGROUP_INET_EGRESS: {ret(0)}}
	if !h.CgroupSkbIngress(sockIn(cg), pk) || h.CgroupSkbEgress(sockIn(cg), pk) {
		t.Error("attach types are mixed up")
	}
}

// Packets without a full socket (or without a cgroup) never reach a program.
func TestHooksNoSocket(t *testing.T) {
	h := newHooks()
	pk := ipv4TCP(addrA, addrB, 1234, 80, nil, true)
	deny := fakeCgroup{ebpf.CGROUP_INET_EGRESS: {ret(0)}}
	for name, o := range map[string]tcpip.PacketOwner{
		"nil owner":  nil,
		"task owner": owner{1, 2},
		"no cgroup":  sockIn(nil),
	} {
		if !h.CgroupSkbEgress(o, pk) {
			t.Errorf("%s: dropped", name)
		}
	}
	if h.CgroupSkbEgress(sockIn(deny), pk) {
		t.Error("control: a socket in a denying cgroup was not dropped")
	}
}

// The program sees the socket's uid and cookie and counts the packet's
// bytes: what the owner's parity gates do natively.
func TestHooksProgramSeesSocketAndPacket(t *testing.T) {
	h := newHooks()
	s := sockIn(nil)
	var seen struct {
		uid    uint32
		ok     bool
		cookie uint64
		length uint64
		mark   uint32
	}
	// Run the program the way the hook does, over the same context.
	pk := ipv4TCP(addrA, addrB, 1234, 80, make([]byte, 100), true)
	pk.Mark = 5
	// r0 = len; exit — the verdict is read back through Run's return value.
	prog := program(linux.BPF_PROG_TYPE_CGROUP_SKB, false, ctxld(0, 0, ctx.SkbLen, ctx.Scalar), exit())
	cx := NewSkbCtx(pk, s, false, h.runner.clock)
	defer cx.Release()
	cx.BeforeProgram(prog.Code())
	n, err := ebpf.Run(prog.Code(), cx, h.runner.cpus)
	if err != nil {
		t.Fatal(err)
	}
	seen.length = n
	seen.uid, seen.ok = cx.SocketUID()
	seen.cookie = cx.SocketCookie()
	seen.mark = pk.Mark
	if seen.length != 140 || !seen.ok || seen.uid != 1000 || seen.cookie == 0 || seen.mark != 5 {
		t.Errorf("seen %+v", seen)
	}
}

// Hooks are installed on the stack while programs are attached and removed
// after.
func TestAttachCallback(t *testing.T) {
	h := newHooks()
	var s stack.Stack
	cb := h.AttachCallback(&s)
	if s.BPFHooks() != nil {
		t.Fatal("hooks installed before any attach")
	}
	cb(true)
	if s.BPFHooks() == nil {
		t.Error("hooks not installed on attach")
	}
	cb(false)
	if s.BPFHooks() != nil {
		t.Error("hooks not removed on the last detach")
	}
}

// No allocation per packet on the cgroup-skb path: the context is pooled and
// the run does not allocate in steady state.
func TestHooksNoAllocs(t *testing.T) {
	h := newHooks()
	// A small counting-style program: load len, mark and ifindex, return 1.
	prog := program(linux.BPF_PROG_TYPE_CGROUP_SKB, false,
		ctxld(2, 0, ctx.SkbLen, ctx.Scalar),
		ctxld(3, 8, ctx.SkbMark, ctx.Scalar),
		ctxld(4, 40, ctx.SkbIfindex, ctx.Scalar),
		mov64i(0, 1), exit())
	cg := fakeCgroup{ebpf.CGROUP_INET_EGRESS: {prog}, ebpf.CGROUP_INET_INGRESS: {prog}}
	s := sockIn(cg)
	sent := ipv4TCP(addrA, addrB, 1234, 80, make([]byte, 100), true)
	got := ipv4TCP(addrA, addrB, 1234, 80, make([]byte, 100), false)
	if n := testing.AllocsPerRun(200, func() {
		if !h.CgroupSkbEgress(s, sent) {
			t.Fatal("dropped")
		}
	}); n != 0 {
		t.Errorf("egress hook allocates %v per packet", n)
	}
	if n := testing.AllocsPerRun(200, func() {
		if !h.CgroupSkbIngress(s, got) {
			t.Fatal("dropped")
		}
	}); n != 0 {
		t.Errorf("ingress hook allocates %v per packet", n)
	}
}

// A program with direct packet access pays a copy into the pooled head, not
// an allocation.
func TestHooksDirectAccessNoAllocs(t *testing.T) {
	h := newHooks()
	// r2 = data; r3 = data_end; r4 = r2 + 20; if r4 > r3 return 0; return 1.
	prog := program(linux.BPF_PROG_TYPE_CGROUP_SKB, true,
		ctxld(2, 76, ctx.SkbData, ctx.Packet),
		ctxld(3, 80, ctx.SkbDataEnd, ctx.PacketEnd),
		mk(ebpf.ClassALU64|ebpf.OpMOV|ebpf.SrcX, 4, 2, 0, 0),
		mk(ebpf.ClassALU64|ebpf.OpADD|ebpf.SrcK, 4, 0, 0, 20),
		mk(ebpf.ClassJMP|ebpf.OpJGT|ebpf.SrcX, 4, 3, 2, 0),
		mov64i(0, 1), exit(),
		mov64i(0, 0), exit())
	cg := fakeCgroup{ebpf.CGROUP_INET_EGRESS: {prog}}
	s := sockIn(cg)
	pk := ipv4TCP(addrA, addrB, 1234, 80, make([]byte, 100), true)
	if !h.CgroupSkbEgress(s, pk) {
		t.Fatal("the bounds-checked program dropped a 140-byte packet")
	}
	if n := testing.AllocsPerRun(200, func() { h.CgroupSkbEgress(s, pk) }); n != 0 {
		t.Errorf("direct access path allocates %v per packet", n)
	}
}

// A payload in several views is read and linearized without allocating and
// without merging the packet's views.
func TestHooksMultiViewNoAllocs(t *testing.T) {
	h := newHooks()
	pa, pb, pc := bytes.Repeat([]byte{1}, 30), bytes.Repeat([]byte{2}, 30), bytes.Repeat([]byte{3}, 30)
	// LD_ABS (r0 = byte at 50: the second part) and a direct-access bounds check.
	ldabs := program(linux.BPF_PROG_TYPE_CGROUP_SKB, false,
		mk(ebpf.ClassALU64|ebpf.OpMOV|ebpf.SrcX, 6, 1, 0, 0),
		mk(ebpf.ClassLD|ebpf.ModeABS|ebpf.SizeB, 0, 0, 0, 80), // 40 headers + 30 + 10: second part
		exit())
	direct := program(linux.BPF_PROG_TYPE_CGROUP_SKB, true,
		ctxld(2, 76, ctx.SkbData, ctx.Packet),
		ctxld(3, 80, ctx.SkbDataEnd, ctx.PacketEnd),
		mov64i(0, 1), exit())
	for _, sent := range []bool{true, false} {
		pk := ipv4TCPViews(addrA, addrB, 1234, 80, sent, pa, pb, pc)
		nviews := len(pk.AsSlices())
		// Linux semantic check through the context.
		cx := NewSkbCtx(pk, tcpSock(), !sent, testClock{})
		cx.BeforeProgram(ldabs.Code())
		if got, err := ebpf.Run(ldabs.Code(), cx, h.runner.cpus); err != nil || got != 2 {
			t.Errorf("sent=%v: LD_ABS in the second view = %d, %v; want 2", sent, got, err)
		}
		cx.BeforeProgram(direct.Code())
		lin := cx.Packet()
		if len(lin) != 40+90 || lin[40] != 1 || lin[40+30] != 2 || lin[40+60] != 3 || lin[129] != 3 {
			t.Errorf("sent=%v: linear head across views: len %d", sent, len(lin))
		}
		cx.Release()
		for name, p := range map[string]*ebpf.Program{"ld_abs": ldabs, "direct": direct} {
			cg := fakeCgroup{ebpf.CGROUP_INET_EGRESS: {p}, ebpf.CGROUP_INET_INGRESS: {p}}
			s := sockIn(cg)
			if n := testing.AllocsPerRun(200, func() { h.CgroupSkbEgress(s, pk) }); n != 0 {
				t.Errorf("sent=%v %s: egress allocates %v per packet over several views", sent, name, n)
			}
		}
		if len(pk.AsSlices()) != nviews {
			t.Errorf("sent=%v: the hook changed the packet's views: %d -> %d", sent, nviews, len(pk.AsSlices()))
		}
	}
}

func BenchmarkCgroupSkbEgressNoProgram(b *testing.B) {
	h := newHooks()
	s := sockIn(fakeCgroup{})
	pk := ipv4TCP(addrA, addrB, 1234, 80, make([]byte, 100), true)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		h.CgroupSkbEgress(s, pk)
	}
}

func BenchmarkCgroupSkbEgress(b *testing.B) {
	h := newHooks()
	prog := program(linux.BPF_PROG_TYPE_CGROUP_SKB, false,
		ctxld(2, 0, ctx.SkbLen, ctx.Scalar), mov64i(0, 1), exit())
	s := sockIn(fakeCgroup{ebpf.CGROUP_INET_EGRESS: {prog}})
	pk := ipv4TCP(addrA, addrB, 1234, 80, make([]byte, 100), true)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		h.CgroupSkbEgress(s, pk)
	}
}

func BenchmarkCgroupSkbIngressDirectAccess(b *testing.B) {
	h := newHooks()
	prog := program(linux.BPF_PROG_TYPE_CGROUP_SKB, true,
		ctxld(2, 76, ctx.SkbData, ctx.Packet),
		ctxld(3, 80, ctx.SkbDataEnd, ctx.PacketEnd),
		mov64i(0, 1), exit())
	s := sockIn(fakeCgroup{ebpf.CGROUP_INET_INGRESS: {prog}})
	pk := ipv4TCP(addrA, addrB, 1234, 80, make([]byte, 100), false)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		h.CgroupSkbIngress(s, pk)
	}
}

func BenchmarkSockCreate(b *testing.B) {
	r := newTestRunner()
	cg := fakeCgroup{ebpf.CGROUP_INET_SOCK_CREATE: {program(linux.BPF_PROG_TYPE_CGROUP_SOCK, false,
		ctxld(2, 4, ctx.SockFamily, ctx.Scalar), mov64i(0, 1), exit())}}
	cx := &SockCtx{Family: linux.AF_INET}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		r.RunCgroup(ebpf.CGROUP_INET_SOCK_CREATE, cg, cx, 0)
	}
}

func BenchmarkSockAddrConnect(b *testing.B) {
	r := newTestRunner()
	cg := fakeCgroup{ebpf.CGROUP_INET4_CONNECT: {program(linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, false,
		ctxld(2, 4, ctx.SockAddrUserIP4, ctx.Scalar), mov64i(0, 1), exit())}}
	cx := &SockAddrCtx{UserIP4: 1}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		r.RunCgroup(ebpf.CGROUP_INET4_CONNECT, cg, cx, 0)
	}
}

func BenchmarkSockopt(b *testing.B) {
	r := newTestRunner()
	cg := fakeCgroup{ebpf.CGROUP_SETSOCKOPT: {program(linux.BPF_PROG_TYPE_CGROUP_SOCKOPT, false,
		ctxld(2, 28, ctx.SockoptOptname, ctx.Scalar), mov64i(0, 1), exit())}}
	cx := &SockoptCtx{Level: 1, Optname: 2}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		r.RunCgroup(ebpf.CGROUP_SETSOCKOPT, cg, cx, 0)
	}
}
