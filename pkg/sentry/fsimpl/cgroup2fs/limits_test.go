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
	"math"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/usermem"
)

func newTestMemory(fs *filesystem, id uint32, parent *memory, max int64) *memory {
	m := &memory{id: id, parent: parent}
	m.maxBytes.Store(max)
	m.highBytes.Store(math.MaxInt64)
	fs.registerMemory(m)
	return m
}

func TestMemoryChargeHierarchy(t *testing.T) {
	fs := &filesystem{} // fs.k == nil: no OOM round is started.
	root := newTestMemory(fs, 1, nil, math.MaxInt64)
	pod := newTestMemory(fs, 2, root, 300<<10)
	ctr := newTestMemory(fs, 3, pod, math.MaxInt64)
	other := newTestMemory(fs, 4, root, math.MaxInt64)

	if err := fs.TryCharge(3, 200<<10); err != nil {
		t.Fatalf("TryCharge below limit: %v", err)
	}
	for _, c := range []struct {
		name string
		m    *memory
		want int64
	}{{"ctr", ctr, 200 << 10}, {"pod", pod, 200 << 10}, {"root", root, 200 << 10}, {"other", other, 0}} {
		if got := c.m.usage.Load(); got != c.want {
			t.Errorf("%s usage = %d, want %d", c.name, got, c.want)
		}
	}

	// 200K + 128K exceeds the pod's 300K although the container itself has no
	// limit: refused, nothing charged anywhere, the pod counts the hit.
	if err := fs.TryCharge(3, 128<<10); err != pgalloc.ErrMemCgLimit {
		t.Fatalf("TryCharge over the ancestor's limit = %v, want ErrMemCgLimit", err)
	}
	for _, m := range []*memory{ctr, pod, root} {
		if got := m.usage.Load(); got != 200<<10 {
			t.Errorf("memory %d usage after refused charge = %d, want %d", m.id, got, 200<<10)
		}
	}
	if pod.evMax.Load() != 1 || root.evMax.Load() != 1 || ctr.evMax.Load() != 0 {
		t.Errorf("max events pod/root/ctr = %d/%d/%d, want 1/1/0", pod.evMax.Load(), root.evMax.Load(), ctr.evMax.Load())
	}

	// A sibling outside the pod is not limited by it.
	if err := fs.TryCharge(4, 1<<20); err != nil {
		t.Errorf("TryCharge in other cgroup: %v", err)
	}

	fs.Uncharge(3, 100<<10)
	if err := fs.TryCharge(3, 128<<10); err != nil {
		t.Errorf("TryCharge after Uncharge: %v", err)
	}
	fs.Uncharge(3, 228<<10)
	fs.Uncharge(4, 1<<20)
	for _, m := range []*memory{ctr, pod, root, other} {
		if got := m.usage.Load(); got != 0 {
			t.Errorf("memory %d usage after all uncharged = %d", m.id, got)
		}
	}

	// Unknown ids (memory cgroup 0, deleted cgroups) are not charged.
	if err := fs.TryCharge(99, 1<<30); err != nil {
		t.Errorf("TryCharge of unknown id: %v", err)
	}
}

func TestMemoryUnchargeForgetsDetached(t *testing.T) {
	fs := &filesystem{}
	m := newTestMemory(fs, 7, nil, math.MaxInt64)
	fs.TryCharge(7, 4096)
	m.detached.Store(true)
	fs.Uncharge(7, 4096)
	if fs.lookupMemory(7) != nil {
		t.Errorf("a detached controller with no charge is still registered")
	}
}

func TestMemoryEventsAndCurrent(t *testing.T) {
	m := &memory{}
	m.usage.Store(12345)
	m.evMax.Store(3)
	m.evOOM.Store(2)
	m.evOOMKill.Store(1)
	var buf bytes.Buffer
	if err := (&memoryEvents{m: m}).Generate(context.Background(), &buf); err != nil {
		t.Fatal(err)
	}
	want := "low 0\nhigh 0\nmax 3\noom 2\noom_kill 1\noom_group_kill 0\nsock_throttled 0\n"
	if buf.String() != want {
		t.Errorf("memory.events = %q, want %q", buf.String(), want)
	}
	buf.Reset()
	(&memoryCurrent{m: m}).Generate(context.Background(), &buf)
	if buf.String() != "12345\n" {
		t.Errorf("memory.current = %q", buf.String())
	}
}

func TestMemoryStat(t *testing.T) {
	m := &memory{}
	m.usage.Store(4096)
	var buf bytes.Buffer
	if err := (&memoryStat{m: m}).Generate(context.Background(), &buf); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"anon 4096\n", "inactive_file 0\n", "active_anon 4096\n"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("memory.stat lacks %q: %q", want, buf.String())
		}
	}
}

func newTestCPU(k *kernel.Kernel, quotaUSec, periodUSec int64) *cpu {
	fs := &filesystem{k: k}
	cg := &cgroup{fs: fs}
	cc := &cpu{c: cg}
	cc.maxUSec.Store(quotaUSec)
	cc.periodUSec.Store(periodUSec)
	cg.closestCtrls.Store(&ctrlSet{kernel.Cgroup2CPU: cc})
	return cc
}

func waitUnthrottled(t *testing.T, cg *cgroup, within time.Duration) {
	t.Helper()
	ch := cg.CPUThrottle()
	if ch == nil {
		return
	}
	select {
	case <-ch:
	case <-time.After(within):
		t.Fatalf("still throttled after %v", within)
	}
}

func TestCPUThrottle(t *testing.T) {
	k := &kernel.Kernel{}
	cc := newTestCPU(k, 50000, 200000) // 50 ms of CPU per 200 ms period
	cg := cc.c

	if cg.ChargeCPU(10 * time.Millisecond) {
		t.Fatalf("throttled after 10 ms of a 50 ms quota")
	}
	if cg.CPUThrottle() != nil || k.CPUThrottledForTest() != 0 {
		t.Fatalf("channel or kernel count set while not throttled")
	}
	if !cg.ChargeCPU(40 * time.Millisecond) {
		t.Fatalf("not throttled at the quota")
	}
	if cg.CPUThrottle() == nil || k.CPUThrottledForTest() != 1 {
		t.Fatalf("no channel or kernel count while throttled: %d", k.CPUThrottledForTest())
	}
	// The period ends on a wall-clock timer, nothing else wakes it.
	waitUnthrottled(t, cg, 2*time.Second)
	if k.CPUThrottledForTest() != 0 {
		t.Errorf("kernel throttled count after refill = %d", k.CPUThrottledForTest())
	}
	if nrPeriods, nrThrottled, usec := cc.throttleStats(); nrPeriods < 1 || nrThrottled != 1 || usec <= 0 {
		t.Errorf("cpu.stat periods/throttled/usec = %d/%d/%d", nrPeriods, nrThrottled, usec)
	}
}

func TestCPUThrottleCarriesOvershoot(t *testing.T) {
	k := &kernel.Kernel{}
	cc := newTestCPU(k, 50000, 200000)
	cg := cc.c
	// 80 ms against a 50 ms quota: the next period starts with 30 ms used, so
	// 20 ms more reach the quota again.
	cg.ChargeCPU(80 * time.Millisecond)
	waitUnthrottled(t, cg, 2*time.Second)
	if cg.ChargeCPU(10 * time.Millisecond) {
		t.Errorf("throttled with 40 of 50 ms used")
	}
	if !cg.ChargeCPU(10 * time.Millisecond) {
		t.Errorf("not throttled with 50 of 50 ms used")
	}
	waitUnthrottled(t, cg, 2*time.Second)
}

func TestCPUThrottleAncestorAndUnlimited(t *testing.T) {
	k := &kernel.Kernel{}
	parent := newTestCPU(k, 50000, 200000)
	child := newTestCPU(k, math.MaxInt64, 100000)
	child.parent = parent
	if !child.c.ChargeCPU(60 * time.Millisecond) {
		t.Fatalf("child of a throttled parent is not throttled")
	}
	if child.c.CPUThrottle() == nil {
		t.Errorf("child has no throttle channel from its parent")
	}
	waitUnthrottled(t, child.c, 2*time.Second)

	// Writing cpu.max "max" releases a throttled cgroup at once.
	cc := newTestCPU(k, 50000, 1000000)
	cc.c.ChargeCPU(60 * time.Millisecond)
	if cc.c.CPUThrottle() == nil {
		t.Fatalf("not throttled")
	}
	cc.maxUSec.Store(math.MaxInt64)
	cc.recheckThrottle()
	if cc.c.CPUThrottle() != nil || k.CPUThrottledForTest() != 0 {
		t.Errorf("still throttled after the quota was removed")
	}
}

func TestIOWeightStored(t *testing.T) {
	ctx := context.Background()
	i := newIOCtrl(nil, nil)
	w := &ioFile{i: i, kind: ioFileWeight}
	read := func() string {
		var buf bytes.Buffer
		w.Generate(ctx, &buf)
		return buf.String()
	}
	if got := read(); got != "default 100\n" {
		t.Errorf("initial io.weight = %q", got)
	}
	for _, s := range []string{"300", "default 400"} {
		if _, err := w.Write(ctx, nil, usermem.BytesIOSequence([]byte(s)), 0); err != nil {
			t.Fatalf("write %q: %v", s, err)
		}
	}
	if got := read(); got != "default 400\n" {
		t.Errorf("io.weight = %q", got)
	}
	if _, err := w.Write(ctx, nil, usermem.BytesIOSequence([]byte("8:0 50")), 0); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != "default 400\n8:0 50\n" {
		t.Errorf("io.weight with a device = %q", got)
	}
	for _, s := range []string{"0", "10001", "x", "8:0", "a:b 5"} {
		if _, err := w.Write(ctx, nil, usermem.BytesIOSequence([]byte(s)), 0); err == nil {
			t.Errorf("write %q succeeded", s)
		}
	}
}
