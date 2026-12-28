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

package ebpf

import (
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

func TestUnprivSysctl(t *testing.T) {
	r := NewRegistry()
	if got := r.Unpriv.Load(); got != 2 {
		t.Fatalf("default %d, want 2", got)
	}
	if err := r.SetUnpriv(0, false); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("write without CAP_SYS_ADMIN: %v, want EPERM", err)
	}
	for _, v := range []int32{-1, 3} {
		if err := r.SetUnpriv(v, true); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("write %d: %v, want EINVAL", v, err)
		}
	}
	for _, v := range []int32{0, 2, 0, 1} {
		if err := r.SetUnpriv(v, true); err != nil {
			t.Fatalf("write %d: %v", v, err)
		}
	}
	// 1 is sticky: only 1 can be written.
	for _, v := range []int32{0, 2} {
		if err := r.SetUnpriv(v, true); !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Errorf("write %d after 1: %v, want EPERM", v, err)
		}
	}
	if err := r.SetUnpriv(1, true); err != nil {
		t.Errorf("write 1 after 1: %v", err)
	}
	if got := r.Unpriv.Load(); got != 1 {
		t.Errorf("value %d, want 1", got)
	}
}

func TestMemoryCap(t *testing.T) {
	r := NewRegistry()
	if err := r.Charge(MemoryCap); err != nil {
		t.Fatalf("charging the whole cap: %v", err)
	}
	if err := r.Charge(1); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Errorf("charge above the cap: %v, want ENOMEM", err)
	}
	r.Uncharge(MemoryCap)
	if err := r.Charge(MemoryCap + 1); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Errorf("charge of more than the cap: %v, want ENOMEM", err)
	}
	if err := r.Charge(MemoryCap - 5); err != nil {
		t.Fatal(err)
	}
	if err := r.Charge(5); err != nil {
		t.Errorf("charge to exactly the cap: %v", err)
	}
	if got := r.Charged(); got != MemoryCap {
		t.Errorf("charged %d, want %d", got, MemoryCap)
	}
}

func TestIDs(t *testing.T) {
	r := NewRegistry()
	a, _ := r.AllocMapID()
	b, _ := r.AllocMapID()
	if a != 1 || b != 2 {
		t.Fatalf("first IDs %d, %d, want 1, 2", a, b)
	}
	r.FreeMapID(a)
	// Cyclic: the freed ID is not reused until the space wraps.
	if c, _ := r.AllocMapID(); c != 3 {
		t.Errorf("next ID %d, want 3", c)
	}
	// Maps and programs have separate spaces.
	if p, _ := r.AllocProgID(); p != 1 {
		t.Errorf("first program ID %d, want 1", p)
	}
	r.mapIDs.next = maxID - 1
	if d, _ := r.AllocMapID(); d != maxID-1 {
		t.Errorf("last ID %d", d)
	}
	if e, _ := r.AllocMapID(); e != 1 {
		t.Errorf("wrapped ID %d, want 1 (2 and 3 are in use)", e)
	}
}

func TestProgramRefs(t *testing.T) {
	r := NewRegistry()
	id, _ := r.AllocProgID()
	u := NewUnverifiedProgram([]linux.EBPFInstruction{{Code: 0xb7, Immediate: 1}, {Code: 0x95}})
	p, err := u.Validate(BPFID(id), linux.BPF_PROG_TYPE_CGROUP_DEVICE)
	if err != nil {
		t.Fatal(err)
	}
	p.Own(r, [linux.BPF_OBJ_NAME_LEN]byte{'x'}, 5, 7, true)
	p.IncRef()
	p.DecRef()
	if n, _ := r.AllocProgID(); n == id {
		t.Fatalf("ID %d reused while referenced", id)
	}
	p.DecRef()
	r.mapIDs = idSpace{}
	r.progIDs.next = 0
	if n, _ := r.AllocProgID(); n != id {
		t.Errorf("ID %d not freed with the last reference", id)
	}
	// 0xb7 0 0 0 1 0 0 0, 0x95 0...: sha256 of those 16 bytes, first 8.
	want := [8]byte{0xb1, 0x14, 0x59, 0xa0, 0xe1, 0x1c, 0xa1, 0x4c}
	if got := p.Tag(); got != want {
		t.Errorf("tag %x, want %x", got, want)
	}
}

func newOwnedProg(t *testing.T, r *Registry) *Program {
	t.Helper()
	id, err := r.AllocProgID()
	if err != nil {
		t.Fatal(err)
	}
	u := NewUnverifiedProgram([]linux.EBPFInstruction{{Code: 0xb7, Immediate: 1}, {Code: 0x95}})
	p, err := u.Validate(BPFID(id), linux.BPF_PROG_TYPE_CGROUP_DEVICE)
	if err != nil {
		t.Fatal(err)
	}
	p.Own(r, [linux.BPF_OBJ_NAME_LEN]byte{'x'}, 5, 7, true)
	p.Publish()
	return p
}

func TestProgByID(t *testing.T) {
	r := NewRegistry()
	if _, ok := r.ProgByID(1); ok {
		t.Fatal("found a program in an empty registry")
	}
	p := newOwnedProg(t, r)
	id := uint32(p.ID())

	// Alive: found, with a reference of its own.
	got, ok := r.ProgByID(id)
	if !ok || got != p {
		t.Fatalf("ProgByID(%d) = %v, %v", id, got, ok)
	}
	p.DecRef() // the creator's: the lookup's reference keeps it alive
	got2, ok := r.ProgByID(id)
	if !ok || got2 != p {
		t.Fatalf("program with one reference left not found")
	}
	got2.DecRef()
	// Registered with no references left: not found.
	p.refs.Store(0)
	if _, ok := r.ProgByID(id); ok {
		t.Errorf("ProgByID(%d) found a program with no references", id)
	}
	p.refs.Store(1)
	got.DecRef() // the last reference (got and p are the same program)

	// Dead: not found, and the ID is free.
	if _, ok := r.ProgByID(id); ok {
		t.Errorf("ProgByID(%d) found a program with no references", id)
	}

	// Freed then reused: the ID finds the new program, not the old one.
	r.progIDs.next = 0
	q := newOwnedProg(t, r)
	if uint32(q.ID()) != id {
		t.Fatalf("ID %d not reused: %d", id, q.ID())
	}
	got3, ok := r.ProgByID(id)
	if !ok || got3 != q || got3 == p {
		t.Errorf("ProgByID(%d) after reuse: %p, %v; want the new program", id, got3, ok)
	}
	got3.DecRef()
	q.DecRef()
}

// A program whose references were not restored (no registry) is never freed
// and its DecRef does not panic.
func TestProgramRestoredDecRef(t *testing.T) {
	u := NewUnverifiedProgram([]linux.EBPFInstruction{{Code: 0xb7, Immediate: 1}, {Code: 0x95}})
	p, err := u.Validate(1, linux.BPF_PROG_TYPE_CGROUP_DEVICE)
	if err != nil {
		t.Fatal(err)
	}
	p.refs.Store(0)
	p.DecRef()
	p.IncRef()
	p.DecRef()
}

// TestRegistryConcurrent has the registry's counters used from many
// goroutines at once (-race): charges, ids and attach counts.
func TestRegistryConcurrent(t *testing.T) {
	r := NewRegistry()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				if err := r.Charge(4096); err == nil {
					r.Uncharge(4096)
				}
				if id, err := r.AllocMapID(); err == nil {
					r.FreeMapID(id)
				}
				if id, err := r.AllocProgID(); err == nil {
					r.FreeProgID(id)
				}
				at := CgroupAttachType(g % int(MAX_CGROUP_BPF_ATTACH_TYPE))
				r.AttachChange(at, 1)
				_ = r.Attached(at)
				r.AttachChange(at, -1)
				r.SocketFilterChange(1)
				r.SocketFilterChange(-1)
				_ = r.Charged()
				if i%50 == 0 {
					r.SetUnpriv(int32(g%2), true)
				}
			}
		}(g)
	}
	wg.Wait()
	if got := r.Charged(); got != 0 {
		t.Errorf("charged %d after all uncharges", got)
	}
}
