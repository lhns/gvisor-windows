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

// DEVMAP_HASH follows kernel/bpf/devmap.c at Linux a79543c1.

package maps

import (
	"encoding/binary"
	"math/bits"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// devmapHash is a hash from slot key to ifindex. Only userspace updates it
// (the tethering programs only read it). Values are struct bpf_devmap_val
// truncated to value_size: ifindex, then the prog id of an XDP program,
// which is always 0 here.
type devmapHash struct {
	*hashMap
}

func newDevmapHash(spec Spec, env Env) (Map, error) {
	// dev_map_alloc_check.
	if spec.MaxEntries == 0 || spec.KeySize != 4 || (spec.ValueSize != 4 && spec.ValueSize != 8) ||
		spec.Flags&^devFlagMask != 0 {
		return nil, linuxerr.EINVAL
	}
	if spec.MaxEntries > 1<<31 {
		return nil, linuxerr.EINVAL
	}
	nb := uint64(1) << bits.Len64(uint64(spec.MaxEntries)-1)
	// dev_map_mem_usage with every slot in use, so the cap bounds the map.
	usage := sizeofBpfDtab + nb*sizeofPtr + uint64(spec.MaxEntries)*sizeofDtabNetdev
	// dev_map_init_map: programs may not write the values.
	h, err := newHashMap(spec, env, spec.Flags|linux.BPF_F_RDONLY_PROG, false, nb, usage)
	if err != nil {
		return nil, err
	}
	return &devmapHash{h}, nil
}

// update is __dev_map_hash_update_elem. A device that does not exist, or a
// program fd (no XDP devmap program can exist here), is EINVAL: that is what
// __dev_map_alloc_node returns for both.
func (d *devmapHash) update(key, value []byte, flags uint64) error {
	if len(value) != int(d.spec.ValueSize) || d.checkKey(key) != nil {
		return linuxerr.EINVAL
	}
	ifindex := binary.LittleEndian.Uint32(value)
	if !updateFlagsOK(flags) || ifindex == 0 {
		return linuxerr.EINVAL
	}
	b, _ := d.bucketOf(key)
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.find(key)
	if e != nil && flags == linux.BPF_NOEXIST {
		return linuxerr.EEXIST
	}
	if d.env.NetDevExists == nil || !d.env.NetDevExists(int32(ifindex)) {
		return linuxerr.EINVAL
	}
	if d.spec.ValueSize == 8 && int32(binary.LittleEndian.Uint32(value[4:])) > 0 {
		return linuxerr.EINVAL
	}
	if e == nil {
		var err error
		if e, err = d.insertLocked(b, key); err != nil {
			return err
		}
	}
	stored := append([]byte(nil), value...)
	clear(stored[min(4, len(stored)):]) // bpf_prog.id = 0
	storeValue(e.val, stored)
	return nil
}

func (d *devmapHash) Update(key, value []byte, flags uint64) error {
	return d.update(key, value, flags)
}

func (d *devmapHash) UpdateProg(key, value []byte, flags uint64, cpu int) error {
	return d.update(key, value, flags)
}
