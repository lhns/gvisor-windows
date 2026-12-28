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
	"sync"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Test helpers: tiny verified programs and packets.

func mk(op, dst, src uint8, off int16, imm int32) ebpf.Insn {
	return ebpf.Insn{Op: op, Dst: dst, Src: src, Off: off, Imm: imm, Aux: ebpf.Aux{Seen: true}}
}

func mov64i(d uint8, imm int32) ebpf.Insn {
	return mk(ebpf.ClassALU64|ebpf.OpMOV|ebpf.SrcK, d, 0, 0, imm)
}
func exit() ebpf.Insn { return mk(ebpf.ClassJMP|ebpf.OpEXIT, 0, 0, 0, 0) }

// ctxld is "rd = *(u32 *)(r1 + off)" annotated with field f.
func ctxld(d uint8, off int16, f ctx.FieldID, k ctx.Kind) ebpf.Insn {
	i := mk(ebpf.ClassLDX|ebpf.ModeMEM|ebpf.SizeW, d, 1, off, 0)
	i.Aux.CtxField, i.Aux.CtxKind = uint16(f), k
	return i
}

// ctxst is "*(u32 *)(r1 + off) = rs" annotated with field f.
func ctxst(off int16, s uint8, f ctx.FieldID) ebpf.Insn {
	i := mk(ebpf.ClassSTX|ebpf.ModeMEM|ebpf.SizeW, 1, s, off, 0)
	i.Aux.CtxField = uint16(f)
	return i
}

func program(typ linux.BPFProgramType, direct bool, insns ...ebpf.Insn) *ebpf.Program {
	p := &ebpf.Program{}
	p.SetVerified(&ebpf.Code{Type: typ, Insns: insns, DirectPacketAccess: direct}, 0, nil, 0, nil)
	return p
}

// ret returns a CGROUP_SKB program that returns v.
func ret(v int32) *ebpf.Program {
	return program(linux.BPF_PROG_TYPE_CGROUP_SKB, false, mov64i(0, v), exit())
}

// fakeCgroup is a Cgroup with fixed effective arrays.
type fakeCgroup map[ebpf.CgroupAttachType][]*ebpf.Program

// fakeLists caches the list of each array (by its first element's address),
// so that acquiring costs no allocation, as with a real cgroup. The test
// programs have no references to balance, so the lists are never released.
var fakeLists sync.Map // **ebpf.Program -> *ebpf.ProgList

func (f fakeCgroup) AcquireEffectiveBPF(at ebpf.CgroupAttachType) *ebpf.ProgList {
	progs := f[at]
	if len(progs) == 0 {
		return nil
	}
	l, ok := fakeLists.Load(&progs[0])
	if !ok {
		l, _ = fakeLists.LoadOrStore(&progs[0], ebpf.NewProgList(progs))
	}
	list := l.(*ebpf.ProgList)
	list.Retain()
	return list
}

// owner is a task stand-in.
type owner struct{ uid, gid uint32 }

func (o owner) KUID() uint32 { return o.uid }
func (o owner) KGID() uint32 { return o.gid }

// testClock is a fixed clock.
type testClock struct{}

func (testClock) MonotonicNS() uint64 { return 1000 }
func (testClock) BootNS() uint64      { return 2000 }

// ipv4TCP returns an IPv4+TCP packet (20+20 bytes of headers, payload after),
// as the stack holds a received one: the headers consumed from the data, or,
// for a sent one, pushed into reserved space.
func ipv4TCP(src, dst [4]byte, sport, dport uint16, payload []byte, sent bool) *stack.PacketBuffer {
	return ipv4TCPViews(src, dst, sport, dport, sent, payload)
}

// ipv4TCPViews is ipv4TCP with the payload in one view per part.
func ipv4TCPViews(src, dst [4]byte, sport, dport uint16, sent bool, parts ...[]byte) *stack.PacketBuffer {
	var payload []byte
	for _, p := range parts {
		payload = append(payload, p...)
	}
	hdrs := make([]byte, 40)
	hdrs[0] = 0x45
	binary.BigEndian.PutUint16(hdrs[2:], uint16(40+len(payload)))
	hdrs[8] = 64
	hdrs[9] = 6
	copy(hdrs[12:], src[:])
	copy(hdrs[16:], dst[:])
	binary.BigEndian.PutUint16(hdrs[20:], sport)
	binary.BigEndian.PutUint16(hdrs[22:], dport)
	hdrs[32] = 5 << 4
	var pk *stack.PacketBuffer
	if sent {
		pk = stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: 40 + 14, // room for a link header
			Payload:            viewsOf(nil, parts),
		})
		copy(pk.TransportHeader().Push(20), hdrs[20:])
		copy(pk.NetworkHeader().Push(20), hdrs[:20])
	} else {
		pk = stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: viewsOf(hdrs, parts),
		})
		pk.NetworkHeader().Consume(20)
		pk.TransportHeader().Consume(20)
	}
	pk.NetworkProtocolNumber = header.IPv4ProtocolNumber
	pk.TransportProtocolNumber = header.TCPProtocolNumber
	return pk
}

// viewsOf returns a buffer with first, if any, and each part as its own view.
func viewsOf(first []byte, parts [][]byte) buffer.Buffer {
	var b buffer.Buffer
	add := func(data []byte) {
		if len(data) > 0 {
			o := buffer.MakeWithData(append([]byte(nil), data...))
			b.Merge(&o)
		}
	}
	add(first)
	for _, p := range parts {
		add(p)
	}
	return b
}

// ipv6UDP returns an IPv6+UDP packet as the stack holds a received one.
func ipv6UDP(src, dst [16]byte, sport, dport uint16, payload []byte) *stack.PacketBuffer {
	hdrs := make([]byte, 48)
	hdrs[0] = 0x60
	binary.BigEndian.PutUint16(hdrs[4:], uint16(8+len(payload)))
	hdrs[6] = 17
	hdrs[7] = 64
	copy(hdrs[8:], src[:])
	copy(hdrs[24:], dst[:])
	binary.BigEndian.PutUint16(hdrs[40:], sport)
	binary.BigEndian.PutUint16(hdrs[42:], dport)
	pk := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(append(hdrs, payload...)),
	})
	pk.NetworkHeader().Consume(40)
	pk.TransportHeader().Consume(8)
	pk.NetworkProtocolNumber = header.IPv6ProtocolNumber
	pk.TransportProtocolNumber = header.UDPProtocolNumber
	return pk
}

var _ tcpip.PacketOwner = owner{}
