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

package maps_test

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// The errno for a net device that does not exist is EINVAL: devmap.c
// __dev_map_alloc_node returns ERR_PTR(-EINVAL) when dev_get_by_index fails
// (the brief expected ENODEV; the port source says otherwise).

func TestDevmapHashFlagsReported(t *testing.T) {
	for _, flags := range []uint32{0, linux.BPF_F_RDONLY, linux.BPF_F_WRONLY, linux.BPF_F_NUMA_NODE} {
		m := newMap(t, spec(linux.BPF_MAP_TYPE_DEVMAP_HASH, 4, 4, 8, flags), newFakeEnv())
		if got, want := m.Flags(), flags|linux.BPF_F_RDONLY_PROG; got != want {
			t.Errorf("flags %#x: Flags() = %#x, want %#x (dev_map_init_map sets RDONLY_PROG)", flags, got, want)
		}
		if m.Spec().Flags != flags {
			t.Errorf("Spec().Flags = %#x, want the requested %#x", m.Spec().Flags, flags)
		}
		m.Release()
	}
}

func TestDevmapHashUpdate(t *testing.T) {
	m := newMap(t, spec(linux.BPF_MAP_TYPE_DEVMAP_HASH, 4, 4, 3, 0), newFakeEnv())
	defer m.Release()
	// The key is the ifindex used as the slot; the value names the device.
	wantErr(t, "insert", nil, m.Update(le32(10), le32(1), linux.BPF_ANY))
	v := make([]byte, 4)
	wantErr(t, "lookup", nil, m.Lookup(le32(10), v, 0))
	if get32(v) != 1 {
		t.Errorf("value = %d, want ifindex 1", get32(v))
	}
	wantErr(t, "lookup missing", linuxerr.ENOENT, m.Lookup(le32(11), v, 0))

	wantErr(t, "unknown ifindex", linuxerr.EINVAL, m.Update(le32(11), le32(99), linux.BPF_ANY))
	wantErr(t, "ifindex 0", linuxerr.EINVAL, m.Update(le32(11), le32(0), linux.BPF_ANY))
	wantErr(t, "negative ifindex", linuxerr.EINVAL, m.Update(le32(11), le32(0xFFFFFFFF), linux.BPF_ANY))
	for _, flags := range []uint64{3, 4, 8, 1 << 32, ^uint64(0)} {
		wantErr(t, "bad flags", linuxerr.EINVAL, m.Update(le32(11), le32(1), flags))
	}
	if got := walk(t, m, 10); len(got) != 1 {
		t.Fatalf("rejected updates inserted keys: %v", got)
	}

	wantErr(t, "NOEXIST existing", linuxerr.EEXIST, m.Update(le32(10), le32(2), linux.BPF_NOEXIST))
	// BPF_EXIST on an absent key is not checked: it inserts (hash devmaps
	// only reject NOEXIST on an existing key).
	wantErr(t, "EXIST absent", nil, m.Update(le32(12), le32(2), linux.BPF_EXIST))
	wantErr(t, "lookup", nil, m.Lookup(le32(12), v, 0))
	if get32(v) != 2 {
		t.Errorf("value = %d, want 2", get32(v))
	}
	wantErr(t, "replace", nil, m.Update(le32(10), le32(3), linux.BPF_EXIST))
	wantErr(t, "lookup", nil, m.Lookup(le32(10), v, 0))
	if get32(v) != 3 {
		t.Errorf("value = %d, want 3", get32(v))
	}

	wantErr(t, "third key", nil, m.Update(le32(13), le32(1), linux.BPF_NOEXIST))
	wantErr(t, "full", linuxerr.E2BIG, m.Update(le32(14), le32(1), linux.BPF_ANY))
	// The device is looked up before the full check.
	wantErr(t, "full with an unknown device", linuxerr.EINVAL, m.Update(le32(14), le32(99), linux.BPF_ANY))
	wantErr(t, "replace while full", nil, m.Update(le32(13), le32(2), linux.BPF_ANY))

	wantErr(t, "delete", nil, m.Delete(le32(13)))
	wantErr(t, "delete again", linuxerr.ENOENT, m.Delete(le32(13)))
	wantErr(t, "insert after delete", nil, m.Update(le32(14), le32(1), linux.BPF_ANY))
	if got := walk(t, m, 10); len(got) != 3 {
		t.Errorf("walk visits %d keys, want 3", len(got))
	}
	wantErr(t, "lookup flags", linuxerr.EINVAL, m.Lookup(le32(10), v, 1))
}

func TestDevmapHashDeviceGone(t *testing.T) {
	f := newFakeEnv()
	m := newMap(t, spec(linux.BPF_MAP_TYPE_DEVMAP_HASH, 4, 4, 3, 0), f)
	defer m.Release()
	delete(f.netdevs, 2)
	wantErr(t, "device 2 is gone", linuxerr.EINVAL, m.Update(le32(1), le32(2), linux.BPF_ANY))
	f.netdevs[2] = true
	wantErr(t, "device 2 is back", nil, m.Update(le32(1), le32(2), linux.BPF_ANY))
}

func TestDevmapHashNoDevices(t *testing.T) {
	// An environment without NetDevExists has no devices.
	env := newFakeEnv().env()
	env.NetDevExists = nil
	m, err := maps.New(spec(linux.BPF_MAP_TYPE_DEVMAP_HASH, 4, 4, 3, 0), env)
	wantErr(t, "New", nil, err)
	defer m.Release()
	wantErr(t, "update", linuxerr.EINVAL, m.Update(le32(1), le32(1), linux.BPF_ANY))
}

func TestDevmapHashValue8(t *testing.T) {
	m := newMap(t, spec(linux.BPF_MAP_TYPE_DEVMAP_HASH, 4, 8, 4, 0), newFakeEnv())
	defer m.Release()
	pm := progMap(t, m)
	val := func(ifindex uint32, fd int32) []byte { return append(le32(ifindex), le32(uint32(fd))...) }

	wantErr(t, "fd 0", nil, m.Update(le32(1), val(1, 0), linux.BPF_ANY))
	wantErr(t, "fd -1", nil, m.Update(le32(2), val(2, -1), linux.BPF_ANY))
	// A program fd needs an XDP devmap program, which does not exist here;
	// Linux gives EINVAL when the fd is not one.
	wantErr(t, "fd 5", linuxerr.EINVAL, m.Update(le32(3), val(1, 5), linux.BPF_ANY))
	wantErr(t, "fd 5, unknown device", linuxerr.EINVAL, m.Update(le32(3), val(99, 5), linux.BPF_ANY))
	wantErr(t, "ifindex 0, fd 5", linuxerr.EINVAL, m.Update(le32(3), val(0, 5), linux.BPF_ANY))

	out := make([]byte, 8)
	wantErr(t, "lookup", nil, m.Lookup(le32(1), out, 0))
	if get32(out) != 1 || get32(out[4:]) != 0 {
		t.Errorf("lookup = %x, want ifindex 1 and prog id 0", out)
	}
	if m.ValueSizeUser() != 8 {
		t.Errorf("ValueSizeUser = %d", m.ValueSizeUser())
	}
	p := pm.LookupProg(le32(2), 0)
	if len(p) != 8 || get32(p) != 2 || get32(p[4:]) != 0 || !aligned8(p) {
		t.Errorf("LookupProg = %x", p)
	}
	if pm.LookupProg(le32(3), 0) != nil {
		t.Error("LookupProg of an absent key is not nil")
	}
}

func TestDevmapHashProg(t *testing.T) {
	m := newMap(t, spec(linux.BPF_MAP_TYPE_DEVMAP_HASH, 4, 4, 4, 0), newFakeEnv())
	defer m.Release()
	pm := progMap(t, m)
	wantErr(t, "insert", nil, m.Update(le32(5), le32(2), linux.BPF_ANY))
	p := pm.LookupProg(le32(5), 0)
	if len(p) != 4 || get32(p) != 2 {
		t.Fatalf("LookupProg = %x", p)
	}
	// The slice survives a delete, as for the other hashes.
	wantErr(t, "DeleteProg", nil, pm.DeleteProg(le32(5)))
	if get32(p) != 2 {
		t.Errorf("held slice changed to %d", get32(p))
	}
	wantErr(t, "DeleteProg again", linuxerr.ENOENT, pm.DeleteProg(le32(5)))
	wantErr(t, "UpdateProg", nil, pm.UpdateProg(le32(5), le32(3), linux.BPF_NOEXIST, 0))
	wantErr(t, "UpdateProg unknown device", linuxerr.EINVAL, pm.UpdateProg(le32(6), le32(99), linux.BPF_ANY, 0))
	if q := pm.LookupProg(le32(5), 0); get32(q) != 3 || &q[0] == &p[0] {
		t.Errorf("re-inserted element reuses memory or has value %d", get32(q))
	}
}

func TestDevmapHashIteration(t *testing.T) {
	m := newMap(t, spec(linux.BPF_MAP_TYPE_DEVMAP_HASH, 4, 4, 100, 0), newFakeEnv())
	defer m.Release()
	for i := uint32(0); i < 60; i++ {
		wantErr(t, "insert", nil, m.Update(le32(i*13+1), le32(1+i%3), linux.BPF_ANY))
	}
	seen := map[uint32]bool{}
	for _, k := range walk(t, m, 100) {
		if seen[get32(k)] {
			t.Fatalf("key %d twice", get32(k))
		}
		seen[get32(k)] = true
	}
	if len(seen) != 60 {
		t.Errorf("walk visits %d keys, want 60", len(seen))
	}
	next := make([]byte, 4)
	wantErr(t, "next of an absent key", nil, m.NextKey(le32(2), next))
	first := make([]byte, 4)
	wantErr(t, "first", nil, m.NextKey(nil, first))
	if !eq(first, next) {
		t.Errorf("next of an absent key = %x, first = %x", next, first)
	}
}
