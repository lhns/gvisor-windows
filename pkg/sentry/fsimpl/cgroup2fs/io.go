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


package cgroup2fs

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

// The io controller stores io.weight, io.bfq.weight and io.max and enforces
// nothing: the sandbox has no block devices to limit (ADR 0038). It exists so
// that runtimes that write these files for --blkio-weight (crun) start.

const (
	ioWeightDefault = 100
	ioWeightMin     = 1
	ioWeightMax     = 10000
)

// ioCtrl is the io controller of a cgroup.
//
// +stateify savable
type ioCtrl struct {
	c        *cgroup
	parent   *ioCtrl
	detached atomicbitops.Bool

	mu sync.Mutex `state:"nosave"`
	// weight is the default weight, devWeights the per-device ones by "MAJ:MIN".
	weight     int64
	devWeights map[string]int64
	// max is the io.max line of each device by "MAJ:MIN".
	max map[string]string
}

func newIOCtrl(c *cgroup, parent *ioCtrl) *ioCtrl {
	return &ioCtrl{
		c:          c,
		parent:     parent,
		weight:     ioWeightDefault,
		devWeights: make(map[string]int64),
		max:        make(map[string]string),
	}
}

// canEnter implements controller.canEnter.
func (i *ioCtrl) canEnter(ctx context.Context, t *kernel.Task) bool { return true }

// cancelEnter implements controller.cancelEnter.
func (i *ioCtrl) cancelEnter(ctx context.Context, t *kernel.Task) {}

// enter implements controller.enter.
func (i *ioCtrl) enter(ctx context.Context, t *kernel.Task) {}

// exit implements controller.exit.
func (i *ioCtrl) exit(ctx context.Context, t *kernel.Task) {}

// canAttach implements controller.canAttach.
func (i *ioCtrl) canAttach(ctx context.Context, actx *attachCtx) bool { return true }

// cancelAttach implements controller.cancelAttach.
func (i *ioCtrl) cancelAttach(ctx context.Context, actx *attachCtx) {}

// attach implements controller.attach.
func (i *ioCtrl) attach(ctx context.Context, actx *attachCtx) {}

// interfaceFiles implements controller.interfaceFiles.
func (i *ioCtrl) interfaceFiles() []interfaceFile {
	return []interfaceFile{
		{name: "io.weight", source: &ioFile{i: i, kind: ioFileWeight}, perm: 0644},
		{name: "io.bfq.weight", source: &ioFile{i: i, kind: ioFileWeight}, perm: 0644},
		{name: "io.max", source: &ioFile{i: i, kind: ioFileMax}, perm: 0644},
	}
}

// interfaceFileNames implements controller.interfaceFileNames.
func (i *ioCtrl) interfaceFileNames() []string {
	return []string{"io.weight", "io.bfq.weight", "io.max"}
}

// detach implements controller.detach.
func (i *ioCtrl) detach() { i.detached.Store(true) }

// isActive implements controller.isActive.
func (i *ioCtrl) isActive() bool { return !i.detached.Load() }

const (
	ioFileWeight = 0
	ioFileMax    = 1
)

// ioFile is io.weight (and io.bfq.weight) or io.max.
//
// +stateify savable
type ioFile struct {
	i    *ioCtrl
	kind int
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *ioFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	f.i.mu.Lock()
	defer f.i.mu.Unlock()
	if f.kind == ioFileMax {
		for _, dev := range sortedKeys(f.i.max) {
			fmt.Fprintf(buf, "%s %s\n", dev, f.i.max[dev])
		}
		return nil
	}
	fmt.Fprintf(buf, "default %d\n", f.i.weight)
	devs := make([]string, 0, len(f.i.devWeights))
	for dev := range f.i.devWeights {
		devs = append(devs, dev)
	}
	sort.Strings(devs)
	for _, dev := range devs {
		fmt.Fprintf(buf, "%s %d\n", dev, f.i.devWeights[dev])
	}
	return nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Write implements vfs.WritableDynamicBytesSource.Write.
//
// io.weight takes "default N", "N" or "MAJ:MIN N" (N 1..10000, "default" for
// the device entry removes it), io.max "MAJ:MIN key=value..." (a device entry
// with all keys "max" is removed). The values are stored only.
func (f *ioFile) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if src.NumBytes() > 1024 {
		return 0, linuxerr.EINVAL
	}
	data := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, data); err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, linuxerr.EINVAL
	}
	f.i.mu.Lock()
	defer f.i.mu.Unlock()
	if f.kind == ioFileMax {
		if !isDevNum(fields[0]) || len(fields) < 2 {
			return 0, linuxerr.EINVAL
		}
		allMax := true
		for _, kv := range fields[1:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || k == "" || v == "" {
				return 0, linuxerr.EINVAL
			}
			if v != "max" {
				allMax = false
			}
		}
		if allMax {
			delete(f.i.max, fields[0])
		} else {
			f.i.max[fields[0]] = strings.Join(fields[1:], " ")
		}
		return int64(len(data)), nil
	}

	dev, val := "default", fields[len(fields)-1]
	switch len(fields) {
	case 1:
	case 2:
		if fields[0] != "default" {
			if !isDevNum(fields[0]) {
				return 0, linuxerr.EINVAL
			}
			dev = fields[0]
		}
	default:
		return 0, linuxerr.EINVAL
	}
	if dev != "default" && val == "default" {
		delete(f.i.devWeights, dev)
		return int64(len(data)), nil
	}
	w, err := strconv.ParseInt(val, 10, 64)
	if err != nil || w < ioWeightMin || w > ioWeightMax {
		return 0, linuxerr.EINVAL
	}
	if dev == "default" {
		f.i.weight = w
	} else {
		f.i.devWeights[dev] = w
	}
	return int64(len(data)), nil
}

// isDevNum returns whether s is "MAJ:MIN".
func isDevNum(s string) bool {
	maj, min, ok := strings.Cut(s, ":")
	if !ok {
		return false
	}
	if _, err := strconv.ParseUint(maj, 10, 32); err != nil {
		return false
	}
	_, err := strconv.ParseUint(min, 10, 32)
	return err == nil
}
