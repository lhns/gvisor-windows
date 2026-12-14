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
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
)

// This file implements the enforcement of memory.max: the filesystem is the
// pgalloc.MemCgCharger of the kernel's memory file (see ADR 0038).

const (
	// oomWaitMax bounds how long an OOM round waits for its victims to exit.
	oomWaitMax = 5 * time.Second
	// oomWaitStep is the polling interval of that wait.
	oomWaitStep = 10 * time.Millisecond
)

// registerMemory makes m findable by the memory file, which knows only ids.
func (fs *filesystem) registerMemory(m *memory) {
	fs.memMu.Lock()
	defer fs.memMu.Unlock()
	if fs.memByID == nil {
		fs.memByID = make(map[uint32]*memory)
	}
	fs.memByID[m.id] = m
}

func (fs *filesystem) lookupMemory(id uint32) *memory {
	fs.memMu.RLock()
	defer fs.memMu.RUnlock()
	return fs.memByID[id]
}

// TryCharge implements pgalloc.MemCgCharger.TryCharge. It adds n bytes to the
// usage of memory cgroup id and its ancestors. If that takes one of them past
// its memory.max, nothing is charged, an OOM round is scheduled for that
// cgroup and pgalloc.ErrMemCgLimit is returned. It runs under the
// memory manager's and the memory file's locks, so its only lock is memMu (read,
// via lookupMemory), a leaf that must stay one; the OOM round itself runs on
// its own goroutine.
func (fs *filesystem) TryCharge(id uint32, n uint64) error {
	m := fs.lookupMemory(id)
	if m == nil {
		return nil
	}
	d := int64(n)
	for cur := m; cur != nil; cur = cur.parent {
		if cur.usage.Add(d) > cur.maxBytes.Load() {
			for q := m; ; q = q.parent {
				q.usage.Add(-d)
				if q == cur {
					break
				}
			}
			fs.memoryOOM(cur)
			return pgalloc.ErrMemCgLimit
		}
	}
	return nil
}

// Uncharge implements pgalloc.MemCgCharger.Uncharge.
func (fs *filesystem) Uncharge(id uint32, n uint64) {
	m := fs.lookupMemory(id)
	if m == nil {
		return
	}
	for cur := m; cur != nil; cur = cur.parent {
		cur.usage.Add(-int64(n))
	}
	fs.forgetMemoryIfIdle(m)
}

// forgetMemoryIfIdle drops a detached controller (deleted cgroup, disabled
// memory controller) from the registry once its last page is gone. It gets no
// new charges: its tasks have moved to another id.
func (fs *filesystem) forgetMemoryIfIdle(m *memory) {
	if m.detached.Load() && m.usage.Load() <= 0 {
		fs.memMu.Lock()
		if fs.memByID[m.id] == m {
			delete(fs.memByID, m.id)
		}
		fs.memMu.Unlock()
	}
}

// memoryOOM records that a charge hit the memory.max of m and starts an OOM
// round unless one is already in flight.
func (fs *filesystem) memoryOOM(m *memory) {
	for cur := m; cur != nil; cur = cur.parent {
		cur.evMax.Add(1)
	}
	if fs.k != nil && m.oomRunning.CompareAndSwap(false, true) {
		go fs.runOOM(m)
	}
}

// notifyMemoryEvents wakes the watchers of memory.events of m and its
// ancestors.
func notifyMemoryEvents(ctx context.Context, m *memory) {
	for cur := m; cur != nil; cur = cur.parent {
		if f := cur.eventsFile; f != nil {
			f.Notify(ctx)
		}
	}
}

// oomVictim is a thread group considered for an OOM kill.
type oomVictim struct {
	tg  *kernel.ThreadGroup
	t   *kernel.Task
	rss uint64
	m   *memory
}

// runOOM is an OOM round for m, the cgroup whose memory.max was hit. It runs
// on its own goroutine, outside every lock of the memory file and the memory
// managers: it counts and notifies the events, kills the thread group with the
// largest resident set in m's subtree (or all of them if memory.oom.group is
// set on the victim's cgroup or one between it and m), and waits for the kill
// to take effect so that faults do not start a second round for the same
// shortage.
func (fs *filesystem) runOOM(m *memory) {
	defer m.oomRunning.Store(false)
	ctx := fs.k.SupervisorContext()

	for cur := m; cur != nil; cur = cur.parent {
		cur.evOOM.Add(1)
	}
	notifyMemoryEvents(ctx, m)

	victims := fs.oomVictims(m)
	if len(victims) == 0 {
		return
	}
	for _, v := range victims {
		v.tg.SendSignal(kernel.SignalInfoPriv(linux.SIGKILL))
		for cur := v.m; cur != nil; cur = cur.parent {
			cur.evOOMKill.Add(1)
		}
		notifyMemoryEvents(ctx, v.m)
	}

	deadline := time.Now().Add(oomWaitMax)
	for time.Now().Before(deadline) {
		alive := false
		for _, v := range victims {
			if v.t.ExitState() < kernel.TaskExitZombie {
				alive = true
				break
			}
		}
		if !alive {
			return
		}
		time.Sleep(oomWaitStep)
	}
}

// oomVictims returns the thread groups to kill for an OOM in m: the one with
// the largest resident set among the tasks of m's subtree, or, if memory.oom.group
// is set on the cgroups between its cgroup and m, all thread groups of the
// topmost such cgroup's subtree.
func (fs *filesystem) oomVictims(m *memory) []oomVictim {
	type entry struct {
		t *kernel.Task
		c *cgroup
	}
	collect := func(root *cgroup) []entry {
		var es []entry
		fs.treeMu.RLock()
		fs.tasksMu.RLock()
		for t := range root.tasks {
			es = append(es, entry{t, root})
		}
		root.walkSubtreeLocked(func(child *cgroup) bool {
			for t := range child.tasks { // +checklocksforce: fs.tasksMu is locked
				es = append(es, entry{t, child})
			}
			return true
		})
		fs.tasksMu.RUnlock()
		fs.treeMu.RUnlock()
		return es
	}
	group := func(es []entry) []oomVictim {
		seen := make(map[*kernel.ThreadGroup]int)
		var vs []oomVictim
		for _, e := range es {
			tg := e.t.ThreadGroup()
			if tg == nil || e.t.ExitState() != kernel.TaskExitNone {
				continue
			}
			var rss uint64
			if mm := e.t.MemoryManager(); mm != nil {
				rss = mm.ResidentSetSize()
			}
			cm := memoryOf(e.c)
			if i, ok := seen[tg]; ok {
				if rss > vs[i].rss {
					vs[i].rss = rss
				}
				continue
			}
			seen[tg] = len(vs)
			vs = append(vs, oomVictim{tg: tg, t: e.t, rss: rss, m: cm})
		}
		return vs
	}

	vs := group(collect(m.c))
	if len(vs) == 0 {
		return nil
	}
	best := vs[0]
	for _, v := range vs[1:] {
		if v.rss > best.rss {
			best = v
		}
	}

	// The topmost cgroup from the victim's up to m with memory.oom.group set.
	var top *memory
	for cur := best.m; cur != nil; cur = cur.parent {
		if cur.oomGroup.Load() {
			top = cur
		}
		if cur == m {
			break
		}
	}
	if top == nil {
		return []oomVictim{best}
	}
	all := group(collect(top.c))
	for cur := top; cur != nil; cur = cur.parent {
		cur.evOOMGroupKill.Add(1)
	}
	return all
}

// memoryOf returns the memory controller that covers c.
func memoryOf(c *cgroup) *memory {
	if set := c.closestCtrls.Load(); set != nil {
		if m, ok := set[kernel.Cgroup2Memory].(*memory); ok {
			return m
		}
	}
	return nil
}
