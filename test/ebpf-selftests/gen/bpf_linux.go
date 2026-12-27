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

//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
	"unsafe"

	"gvisor.dev/gvisor/pkg/ebpf/verifier/selftest"
)

// Raw bpf(2) for the native judge: offsets from union bpf_attr in
// include/uapi/linux/bpf.h.
const (
	bpfMapCreate = 0
	bpfProgLoad  = 5
)

func bpf(cmd int, attr []byte) (int, error) {
	r, _, e := unix.Syscall(unix.SYS_BPF, uintptr(cmd), uintptr(unsafe.Pointer(&attr[0])), uintptr(len(attr)))
	if e != 0 {
		return -1, e
	}
	return int(r), nil
}

func createMap(m selftest.Map) (int, error) {
	a := make([]byte, 128)
	binary.LittleEndian.PutUint32(a[0:], m.Type)
	binary.LittleEndian.PutUint32(a[4:], m.KeySize)
	binary.LittleEndian.PutUint32(a[8:], m.ValueSize)
	binary.LittleEndian.PutUint32(a[12:], m.MaxEntries)
	binary.LittleEndian.PutUint32(a[16:], m.Flags)
	copy(a[28:44], m.Name)
	return bpf(bpfMapCreate, a)
}

// maps is a set of created maps, shared by all mutants of a parent.
type maps struct{ fds []int }

func newMaps(specs []selftest.Map) (*maps, error) {
	ms := &maps{}
	for _, s := range specs {
		fd, err := createMap(s)
		if err != nil {
			ms.close()
			return nil, fmt.Errorf("map type %d: %v", s.Type, err)
		}
		ms.fds = append(ms.fds, fd)
	}
	return ms, nil
}

func (ms *maps) close() {
	for _, fd := range ms.fds {
		syscall.Close(fd)
	}
	ms.fds = nil
}

// load loads insns (map references are indexes) as a privileged program with
// exactly the case's type, attach type and flags, log level 0.
func (ms *maps) load(c *selftest.Case, insns []selftest.Insn) selftest.Native {
	w := make([]selftest.Insn, len(insns))
	copy(w, insns)
	for i := 0; i < len(w); i++ {
		if w[i].IsLDImm64() {
			if w[i].IsMapLoad() {
				if idx := int(w[i].Imm); idx >= 0 && idx < len(ms.fds) {
					w[i].Imm = int32(ms.fds[idx])
				} else {
					w[i].Imm = -1
				}
			}
			i++
		}
	}
	raw := selftest.Encode(w)
	license := []byte("GPL\x00")
	a := make([]byte, 128)
	binary.LittleEndian.PutUint32(a[0:], c.ProgType)
	binary.LittleEndian.PutUint32(a[4:], uint32(len(w)))
	binary.LittleEndian.PutUint64(a[8:], uint64(uintptr(unsafe.Pointer(&raw[0]))))
	binary.LittleEndian.PutUint64(a[16:], uint64(uintptr(unsafe.Pointer(&license[0]))))
	binary.LittleEndian.PutUint32(a[44:], c.ProgFlags)
	binary.LittleEndian.PutUint32(a[68:], c.ExpectedAttach)
	fd, err := bpf(bpfProgLoad, a)
	// EAGAIN is transient (seen once on a tc ld_abs table case).
	for try := 0; try < 5 && err == syscall.EAGAIN; try++ {
		fd, err = bpf(bpfProgLoad, a)
	}
	if err == nil {
		syscall.Close(fd)
		return selftest.Native{Verdict: selftest.Accept}
	}
	n := selftest.Native{Verdict: selftest.Reject}
	if en, ok := err.(syscall.Errno); ok {
		n.Errno = int(en)
	}
	return n
}
