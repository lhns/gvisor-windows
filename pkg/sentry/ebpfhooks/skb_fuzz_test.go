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

// FuzzSkbRunProgs runs random packets through random programs (verified or
// not: raw instructions with random Aux, the real helpers) in the skb context,
// through Runner.RunProgs and RunFilter. Nothing may panic (the interpreter
// turns a panic into a defect, which the test reads as a failure), the
// packet must stay as it was when no program may write it, and the verdict
// must be well formed.
//
// Input: byte 0 = packet kind (low 2 bits: IPv4 TCP, IPv6 UDP, IPv4 TCP in two
// views, raw bytes as the packet), bit 2 sent, bit 3 filter mode (socket
// filter at the transport header), bits 4-5 program count - 1, bit 6 the
// first program has direct packet access, bit 7 a socket; byte 1 = payload
// length; the payload; then 12 bytes per slot (raw instruction, 4 bytes
// Aux), cut into the programs.

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const skbFuzzSlot = 12

func skbFuzzPrograms(typ linux.BPFProgramType, n int, direct bool, in []byte) []*ebpf.Program {
	tbl := ctx.Lookup(typ)
	slots := min(len(in)/skbFuzzSlot, 128)
	var progs []*ebpf.Program
	per := max(slots/n, 1)
	for p := 0; p < n && p*per < slots; p++ {
		lo, hi := p*per, min((p+1)*per, slots)
		if p == n-1 {
			hi = slots
		}
		raw := make([]linux.EBPFInstruction, hi-lo)
		for i := range raw {
			b := in[(lo+i)*skbFuzzSlot:]
			raw[i] = linux.EBPFInstruction{Code: b[0], Registers: b[1],
				Offset: int16(binary.LittleEndian.Uint16(b[2:])), Immediate: int32(binary.LittleEndian.Uint32(b[4:]))}
		}
		insns, err := ebpf.Decode(raw)
		if err != nil {
			continue
		}
		for i := range insns {
			a := in[(lo+i)*skbFuzzSlot+8:]
			x := &insns[i].Aux
			x.Seen = a[0]&1 == 0
			x.CtxKind = ctx.Kind(a[0] >> 1 & 0xf % 11)
			x.CtxShift = a[0] >> 5
			switch {
			case a[1] == 0:
			case a[1]&0x80 != 0:
				x.CtxField = uint16(a[1] & 0x7f)
			default:
				x.CtxField = uint16(tbl.Fields[int(a[1]-1)%len(tbl.Fields)].ID)
			}
			x.Helper = helpers.Lookup(int32(a[2]), typ, 0)
		}
		pr := &ebpf.Program{}
		pr.SetVerified(&ebpf.Code{Type: typ, Insns: insns, DirectPacketAccess: direct || p%2 == 1}, 0, nil, 0, nil)
		progs = append(progs, pr)
	}
	return progs
}

func skbFuzzPacket(kind byte, sent bool, payload []byte) *stack.PacketBuffer {
	switch kind & 3 {
	case 0:
		return ipv4TCP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1000, 2000, payload, sent)
	case 1:
		return ipv6UDP([16]byte{1: 1}, [16]byte{1: 2}, 53, 5353, payload)
	case 2:
		h := len(payload) / 2
		return ipv4TCPViews([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1000, 2000, sent, payload[:h], payload[h:])
	}
	// Raw bytes, no parsed headers: whatever the program makes of them.
	pk := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), payload...))})
	pk.NetworkProtocolNumber = header.IPv4ProtocolNumber
	return pk
}

func skbFuzzOne(t testing.TB, in []byte) {
	if len(in) < 2 {
		return
	}
	kind, plen := in[0], int(in[1])
	in = in[2:]
	if len(in) < plen {
		plen = len(in)
	}
	payload, prog := in[:plen], in[plen:]
	sent, filter := kind&4 != 0, kind&8 != 0
	typ := linux.BPF_PROG_TYPE_CGROUP_SKB
	if filter {
		typ = linux.BPF_PROG_TYPE_SOCKET_FILTER
	}
	progs := skbFuzzPrograms(typ, int(kind>>4&3)+1, kind&0x40 != 0, prog)

	var sock *SockState
	if kind&0x80 != 0 {
		sock = NewSockState(owner{1000, 1000}, 1000, nil, 2, 1, 6)
	}
	r := NewRunner(ebpf.NewCPUSlots(2), testClock{})
	mkctx := func() (*SkbCtx, *stack.PacketBuffer) {
		pk := skbFuzzPacket(kind, sent, payload)
		c := NewSkbCtx(pk, sock, !sent, testClock{})
		c.SetTask(1, 1, 1000, 1000)
		if filter {
			c.SetBase(20)
		}
		return c, pk
	}
	before := func(pk *stack.PacketBuffer) []byte {
		v := pk.ToView()
		defer v.Release()
		return v.ToSlice()
	}

	// A panic anywhere in the run is a defect with this reason.
	c, pk := mkctx()
	want := before(pk)
	for _, p := range progs {
		c.BeforeProgram(p.Code())
		if _, err := ebpf.Run(p.Code(), c, r.cpus); err != nil {
			if d, ok := err.(*ebpf.Defect); ok && strings.HasPrefix(d.Reason, "interpreter panic") {
				t.Fatalf("%v\ninput %x", err, in)
			}
		}
	}
	c.Release()
	if got := before(pk); !bytes.Equal(got, want) {
		t.Fatalf("a program that cannot write the packet changed it\ninput %x", in)
	}

	c, pk = mkctx()
	if filter {
		for _, p := range progs {
			r.RunFilter(p, c)
		}
	} else {
		v := r.RunProgs(progs, sent, c, Verdict{})
		if v.Denied && v.Retval >= 0 {
			t.Fatalf("denied with retval %d\ninput %x", v.Retval, in)
		}
	}
	c.Release()
	if got := before(pk); !bytes.Equal(got, want) {
		t.Fatalf("a run changed the packet\ninput %x", in)
	}
}

func skbFuzzSeeds() [][]byte {
	var out [][]byte
	for k := byte(0); k < 4; k++ {
		for _, ins := range [][]ebpf.Insn{
			{mov64i(0, 1), exit()},
			{mov64i(0, 0), exit()},
			{ctxld(2, 76, 4, ctx.Packet), ctxld(3, 80, 5, ctx.PacketEnd), exit()},
		} {
			b := []byte{k | 0xf0&^0x30, 20}
			b = append(b, make([]byte, 20)...)
			for _, i := range ins {
				var s [skbFuzzSlot]byte
				s[0], s[1] = i.Op, i.Dst&0xf|i.Src<<4
				binary.LittleEndian.PutUint16(s[2:], uint16(i.Off))
				binary.LittleEndian.PutUint32(s[4:], uint32(i.Imm))
				s[9] = uint8(i.Aux.CtxField)
				b = append(b, s[:]...)
			}
			out = append(out, b)
		}
	}
	return out
}

func FuzzSkbRunProgs(f *testing.F) {
	for _, s := range skbFuzzSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in []byte) { skbFuzzOne(t, in) })
}

func TestSkbRunProgsRandomInputs(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	seeds := skbFuzzSeeds()
	for i := 0; i < 5000; i++ {
		var in []byte
		if i%3 == 0 {
			in = make([]byte, 2+rng.Intn(60)+skbFuzzSlot*(1+rng.Intn(40)))
			rng.Read(in)
		} else {
			in = append([]byte(nil), seeds[rng.Intn(len(seeds))]...)
			for k := rng.Intn(5); k >= 0; k-- {
				in[rng.Intn(len(in))] = byte(rng.Intn(256))
			}
		}
		skbFuzzOne(t, in)
	}
}
