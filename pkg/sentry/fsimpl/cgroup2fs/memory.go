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
	"math"
	"strconv"
	"strings"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// +stateify savable
type memory struct {
	c        *cgroup
	parent   *memory
	id       uint32
	detached atomicbitops.Bool

	// maxBytes is the memory limit representing the memory.max limit.
	// +checkatomic
	maxBytes atomicbitops.Int64
	// highBytes is the memory limit representing the memory.high limit.
	// +checkatomic
	highBytes atomicbitops.Int64
	// lowBytes is the memory.low setting (--memory-reservation). It is stored
	// only, and warned about at the start of the container (warn.go). Not saved.
	// +checkatomic
	lowBytes atomicbitops.Int64 `state:"nosave"`
	// oomGroup is the memory.oom.group setting.
	// +checkatomic
	oomGroup atomicbitops.Bool

	// usage is the charge of this cgroup and its descendants in bytes, kept
	// by the memory file (see filesystem.TryCharge). memory.current is this.
	// +checkatomic
	usage atomicbitops.Int64

	// The counters of memory.events. Like the file they are hierarchical: an
	// event of a cgroup counts in all its ancestors too.
	// +checkatomic
	evMax atomicbitops.Uint64
	// +checkatomic
	evOOM atomicbitops.Uint64
	// +checkatomic
	evOOMKill atomicbitops.Uint64
	// +checkatomic
	evOOMGroupKill atomicbitops.Uint64

	// eventsFile is the inode of memory.events, notified (inotify, poll) when
	// a counter changes. conmon watches it to learn of an OOM kill.
	eventsFile *eventFile

	// oomRunning is true while an OOM round (events, victim, kill) of this
	// cgroup is in flight, so that faults of other tasks do not start another.
	oomRunning atomicbitops.Bool `state:"nosave"`
}

// canEnter implements controller.canEnter.
func (m *memory) canEnter(ctx context.Context, t *kernel.Task) bool { return true }

// cancelEnter implements controller.cancelEnter.
func (m *memory) cancelEnter(ctx context.Context, t *kernel.Task) {}

// enter implements controller.enter.
func (m *memory) enter(ctx context.Context, t *kernel.Task) {
	t.SetMemCgID(m.id)
}

// exit implements controller.exit.
func (m *memory) exit(ctx context.Context, t *kernel.Task) {
	t.SetMemCgID(0)
}

// canAttach implements controller.canAttach.
func (m *memory) canAttach(ctx context.Context, actx *attachCtx) bool { return true }

// cancelAttach implements controller.cancelAttach.
func (m *memory) cancelAttach(ctx context.Context, actx *attachCtx) {}

// attach implements controller.attach.
func (m *memory) attach(ctx context.Context, actx *attachCtx) {
	for t := range actx.tasks {
		t.SetMemCgID(m.id)
	}
}

// interfaceFiles implements controller.interfaceFiles.
func (m *memory) interfaceFiles() []interfaceFile {
	return []interfaceFile{
		{
			name:    "memory.events",
			source:  &memoryEvents{m: m},
			perm:    0444,
			isEvent: true,
			onEventCreated: func(inode *eventFile) {
				m.eventsFile = inode
			},
		},
		{name: "memory.current", source: &memoryCurrent{m: m}, perm: 0444},
		{name: "memory.stat", source: &memoryStat{m: m}, perm: 0444},
		{name: "memory.max", source: &memoryMax{m: m}, perm: 0644},
		{name: "memory.high", source: &memoryHigh{m: m}, perm: 0644},
		{name: "memory.low", source: &memoryLow{m: m}, perm: 0644},
		{name: "memory.oom.group", source: &memoryOOMGroup{m: m}, perm: 0644, nsDelegatable: true},
	}
}

// interfaceFileNames implements controller.interfaceFileNames.
func (m *memory) interfaceFileNames() []string {
	return []string{"memory.events", "memory.current", "memory.stat", "memory.max", "memory.high", "memory.low", "memory.oom.group"}
}

// +stateify savable
type memoryEvents struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (me *memoryEvents) Generate(ctx context.Context, buf *bytes.Buffer) error {
	fmt.Fprintf(buf, "low 0\nhigh 0\nmax %d\noom %d\noom_kill %d\noom_group_kill %d\nsock_throttled 0\n",
		me.m.evMax.Load(), me.m.evOOM.Load(), me.m.evOOMKill.Load(), me.m.evOOMGroupKill.Load())
	return nil
}

// +stateify savable
type memoryCurrent struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (mc *memoryCurrent) Generate(ctx context.Context, buf *bytes.Buffer) error {
	fmt.Fprintf(buf, "%d\n", max(mc.m.usage.Load(), 0))
	return nil
}

// +stateify savable
type memoryStat struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate. Everything charged to
// the cgroup is anonymous or tmpfs memory that nothing reclaims, so it all
// reads as active anon; page cache is not accounted. Podman and Docker read
// inactive_file to compute the usage they show.
func (ms *memoryStat) Generate(ctx context.Context, buf *bytes.Buffer) error {
	anon := max(ms.m.usage.Load(), 0)
	fmt.Fprintf(buf, "anon %d\nfile 0\nkernel 0\nkernel_stack 0\npagetables 0\nsock 0\nshmem 0\nfile_mapped 0\nfile_dirty 0\nfile_writeback 0\ninactive_anon 0\nactive_anon %d\ninactive_file 0\nactive_file 0\nunevictable 0\nslab_reclaimable 0\nslab_unreclaimable 0\nslab 0\npgfault 0\npgmajfault 0\n", anon, anon)
	return nil
}

// +stateify savable
type memoryMax struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (mm *memoryMax) Generate(ctx context.Context, buf *bytes.Buffer) error {
	val := mm.m.maxBytes.Load()
	if val == math.MaxInt64 {
		buf.WriteString("max\n")
	} else {
		fmt.Fprintf(buf, "%d\n", val)
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
//
// A charge that would take the cgroup past memory.max fails; see
// filesystem.TryCharge. Lowering memory.max below the current usage does not
// kill anything until the next allocation.
func (mm *memoryMax) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if src.NumBytes() > 1024 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	str := strings.TrimSpace(string(buf))
	val, err := parseMemoryLimit(str)
	if err != nil {
		return 0, linuxerr.EINVAL
	}
	mm.m.maxBytes.Store(val)
	return int64(len(buf)), nil
}

// +stateify savable
type memoryHigh struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (mh *memoryHigh) Generate(ctx context.Context, buf *bytes.Buffer) error {
	val := mh.m.highBytes.Load()
	if val == math.MaxInt64 {
		buf.WriteString("max\n")
	} else {
		fmt.Fprintf(buf, "%d\n", val)
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
//
// Note: Although memory.high is writable and remembers the value, nothing is enforced.
func (mh *memoryHigh) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if src.NumBytes() > 1024 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	str := strings.TrimSpace(string(buf))
	val, err := parseMemoryLimit(str)
	if err != nil {
		return 0, linuxerr.EINVAL
	}
	mh.m.highBytes.Store(val)
	return int64(len(buf)), nil
}

// memoryLow is memory.low: stored only, nothing is enforced.
//
// +stateify savable
type memoryLow struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (ml *memoryLow) Generate(ctx context.Context, buf *bytes.Buffer) error {
	val := ml.m.lowBytes.Load()
	if val == math.MaxInt64 {
		buf.WriteString("max\n")
	} else {
		fmt.Fprintf(buf, "%d\n", val)
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (ml *memoryLow) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if src.NumBytes() > 1024 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	val, err := parseMemoryLimit(strings.TrimSpace(string(buf)))
	if err != nil {
		return 0, linuxerr.EINVAL
	}
	ml.m.lowBytes.Store(val)
	return int64(len(buf)), nil
}

// +stateify savable
type memoryOOMGroup struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (mo *memoryOOMGroup) Generate(ctx context.Context, buf *bytes.Buffer) error {
	if mo.m.oomGroup.Load() {
		buf.WriteString("1\n")
	} else {
		buf.WriteString("0\n")
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
//
// With memory.oom.group set, an OOM kill in the cgroup kills every task of it.
func (mo *memoryOOMGroup) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if src.NumBytes() > 1024 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	str := strings.TrimSpace(string(buf))
	val, err := strconv.ParseInt(str, 10, 64)
	if err != nil || (val != 0 && val != 1) {
		return 0, linuxerr.EINVAL
	}
	mo.m.oomGroup.Store(val == 1)
	return int64(len(buf)), nil
}

// detach implements controller.detach.
func (m *memory) detach() {
	m.detached.Store(true)
	m.c.fs.forgetMemoryIfIdle(m)
}

// isActive implements controller.isActive.
func (m *memory) isActive() bool {
	return !m.detached.Load()
}

func parseMemoryLimit(str string) (int64, error) {
	if str == "max" {
		return math.MaxInt64, nil
	}
	if len(str) == 0 {
		return 0, fmt.Errorf("empty memory limit")
	}

	idx := -1
	for i := 0; i < len(str); i++ {
		c := str[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			idx = i
			break
		}
	}

	var numStr, suffix string
	if idx == -1 {
		numStr = str
	} else {
		numStr = str[:idx]
		suffix = strings.ToLower(str[idx:])
	}

	val, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil {
		return 0, err
	}
	if val < 0 {
		return 0, fmt.Errorf("negative memory limit: %d", val)
	}

	result := val
	if suffix != "" {
		var shift uint
		switch {
		case strings.HasPrefix(suffix, "k"):
			shift = 10
		case strings.HasPrefix(suffix, "m"):
			shift = 20
		case strings.HasPrefix(suffix, "g"):
			shift = 30
		case strings.HasPrefix(suffix, "t"):
			shift = 40
		case strings.HasPrefix(suffix, "p"):
			shift = 50
		case strings.HasPrefix(suffix, "e"):
			shift = 60
		default:
			return 0, fmt.Errorf("invalid suffix %q", suffix)
		}

		rem := suffix[1:]
		if rem != "" && rem != "b" && rem != "ib" {
			return 0, fmt.Errorf("invalid suffix configuration %q", suffix)
		}

		if val > (math.MaxInt64 >> shift) {
			return 0, fmt.Errorf("value overflowed")
		}
		result = val << shift
	}

	if result != math.MaxInt64 {
		result = result &^ int64(hostarch.PageSize-1)
	}
	return result, nil
}
