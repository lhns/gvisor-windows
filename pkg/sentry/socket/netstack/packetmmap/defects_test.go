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

package packetmmap

import (
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/defecttest"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

// TestMain fails the run if the netstack hit a defect nobody expected (ADR 0087).
func TestMain(m *testing.M) { defecttest.Main(m) }

// expectOneHit runs f, which must not panic, and checks the defect grew by one.
func expectOneHit(t *testing.T, f func()) {
	t.Helper()
	grew := defecttest.Expect(t, &tcpip.Defects.PacketMMapVersion, func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("panicked: %v", r)
			}
		}()
		f()
	})
	if grew != 1 {
		t.Errorf("packetmmap_version defect hit %d times, want 1", grew)
	}
}

// TestInitBadVersion: a TPACKET version other than V1 and V2 (which
// setsockopt(PACKET_VERSION) validates) is refused with EINVAL.
func TestInitBadVersion(t *testing.T) {
	s := stack.New(stack.Options{})
	defer s.Destroy()
	var m Endpoint
	expectOneHit(t, func() {
		err := m.Init(context.Background(), stack.PacketMMapOpts{Stack: s, Wq: &waiter.Queue{}, Version: 7, Req: &tcpip.TpacketReq{}})
		if err != linuxerr.EINVAL {
			t.Errorf("Init = %v, want EINVAL", err)
		}
	})
}

// TestHandlePacketBadVersion: a packet for an endpoint with a bad version is
// dropped and counted, not written to the ring.
func TestHandlePacketBadVersion(t *testing.T) {
	s := stack.New(stack.Options{})
	defer s.Destroy()
	m := Endpoint{mode: rxRingBuffer, stack: s, version: 7, wq: &waiter.Queue{}}
	b := make([]byte, header.IPv4MinimumSize)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer pkt.DecRef()
	expectOneHit(t, func() {
		if !m.HandlePacket(1, header.IPv4ProtocolNumber, pkt) {
			t.Error("HandlePacket = false, want true (dropped)")
		}
		if got := m.Stats().Dropped; got != 1 {
			t.Errorf("dropped = %d, want 1", got)
		}
	})
}
