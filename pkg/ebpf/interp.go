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
	"errors"

	"gvisor.dev/gvisor/pkg/ebpf/ctx"
)

// MaxRunInsns is the per-run instruction budget.
const MaxRunInsns = 1_000_000

// ErrDefect is stub.
var ErrDefect = errors.New("ebpf: program defect")

// ErrCtxStoreRefused is stub.
var ErrCtxStoreRefused = errors.New("ebpf: context store refused")

// Defect is a stub.
type Defect struct{}

func (*Defect) Error() string { return "defect" }

// PacketLoader is stub.
type PacketLoader interface {
	LoadPacket(off int32, buf []byte) bool
}

// DefectCount is a stub.
func DefectCount() uint64 { return 0 }

// Run is a stub.
func Run(c *Code, cx ctx.Context, cpus *CPUSlots) (uint64, error) {
	ret, _, err := run(c, cx, cpus, true)
	return ret, err
}

func run(c *Code, cx ctx.Context, cpus *CPUSlots, recoverPanics bool) (ret uint64, executed int, err error) {
	return 0, 0, errors.New("ebpf: not implemented")
}
