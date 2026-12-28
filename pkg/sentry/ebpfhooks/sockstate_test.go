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
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
)

func TestSockStateOwner(t *testing.T) {
	s := NewSockState(owner{7, 8}, 1000, nil, 2, 1, 6)
	if s.KUID() != 7 || s.KGID() != 8 {
		t.Errorf("KUID/KGID = %d/%d, want the creator's 7/8 (iptables owner match is unchanged)", s.KUID(), s.KGID())
	}
	if s.UID() != 1000 {
		t.Errorf("UID = %d, want the creator's fsuid 1000", s.UID())
	}
	s.SetUID(55)
	if s.UID() != 55 || s.KUID() != 7 {
		t.Errorf("after SetUID(55): UID %d KUID %d, want 55 and 7 (fchown moves sk_uid only)", s.UID(), s.KUID())
	}
}

func TestSockStateCookie(t *testing.T) {
	a := NewSockState(owner{}, 0, nil, 2, 1, 6)
	b := NewSockState(owner{}, 0, nil, 2, 1, 6)
	ca := a.Cookie()
	if ca == 0 {
		t.Fatal("cookie is 0")
	}
	if a.Cookie() != ca {
		t.Error("cookie is not stable")
	}
	if cb := b.Cookie(); cb == 0 || cb == ca {
		t.Errorf("second cookie %d, first %d: want distinct non-zero", cb, ca)
	}
	a.SetUID(9)
	if a.Cookie() != ca {
		t.Error("fchown changed the cookie")
	}
}

func TestSockStateCookieConcurrent(t *testing.T) {
	s := NewSockState(owner{}, 0, nil, 2, 1, 6)
	var wg sync.WaitGroup
	got := make([]uint64, 16)
	for i := range got {
		wg.Add(1)
		go func() { defer wg.Done(); got[i] = s.Cookie() }()
	}
	wg.Wait()
	for _, c := range got {
		if c == 0 || c != got[0] {
			t.Fatalf("racing first uses gave %v, want one cookie", got)
		}
	}
}

func TestSockStateClone(t *testing.T) {
	cg := fakeCgroup{}
	l := NewSockState(owner{7, 8}, 1000, cg, 2, 1, 6)
	lc := l.Cookie()
	c := l.Clone().(*SockState)
	if c == l {
		t.Fatal("Clone returned the listener's state")
	}
	if c.UID() != 1000 || c.KUID() != 7 || c.Cgroup() == nil {
		t.Errorf("clone: uid %d kuid %d cgroup %v, want the listener's", c.UID(), c.KUID(), c.Cgroup())
	}
	if cc := c.Cookie(); cc == 0 || cc == lc {
		t.Errorf("clone cookie %d, listener %d: want its own", cc, lc)
	}
	c.SetUID(1)
	if l.UID() != 1000 {
		t.Error("fchown of the accepted socket changed the listener")
	}
}

func TestOwnerState(t *testing.T) {
	s := NewSockState(owner{}, 0, nil, 2, 1, 6)
	if OwnerState(s) != s {
		t.Error("OwnerState(SockState) lost it")
	}
	if OwnerState(owner{}) != nil || OwnerState(nil) != nil {
		t.Error("a task or nil owner has no socket state")
	}
	var _ tcpip.PacketOwner = s
}
