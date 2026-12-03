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
	"math"
	"slices"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/bitmap"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

func TestCPUJobWeight(t *testing.T) {
	for _, c := range []struct {
		w    int64
		want int
	}{{100, 0}, {1, 1}, {20, 1}, {39, 2}, {59, 3}, {99, 5}, {101, 5}, {500, 9}, {10000, 9}} {
		if got := cpuJobWeight(c.w); got != c.want {
			t.Errorf("cpuJobWeight(%d) = %d, want %d", c.w, got, c.want)
		}
	}
}

func TestCPULimitsWithin(t *testing.T) {
	for _, c := range []struct {
		name     string
		own, anc cpuLimits
		want     cpuLimits
	}{
		{"none", cpuLimits{}, cpuLimits{}, cpuLimits{}},
		{"inherits", cpuLimits{}, cpuLimits{capCores: 2, weight: 3, cpus: []int{0, 1}}, cpuLimits{capCores: 2, weight: 3, cpus: []int{0, 1}}},
		{"stricter cap and weight win", cpuLimits{capCores: 1, weight: 7}, cpuLimits{capCores: 2, weight: 3}, cpuLimits{capCores: 1, weight: 3}},
		{"looser own is cut", cpuLimits{capCores: 4}, cpuLimits{capCores: 2}, cpuLimits{capCores: 2}},
		{"cpus intersect", cpuLimits{cpus: []int{1, 2, 3}}, cpuLimits{cpus: []int{0, 1, 2}}, cpuLimits{cpus: []int{1, 2}}},
		{"cpus outside the ancestor's", cpuLimits{cpus: []int{3}}, cpuLimits{cpus: []int{0, 1}}, cpuLimits{cpus: []int{0, 1}}},
		{"own cpus, ancestor has none", cpuLimits{cpus: []int{2}}, cpuLimits{}, cpuLimits{cpus: []int{2}}},
	} {
		if got := c.own.within(c.anc); !got.equal(c.want) {
			t.Errorf("%s: %+v within %+v = %+v, want %+v", c.name, c.own, c.anc, got, c.want)
		}
	}
}

type fakeCPUGroup struct {
	capCores float64
	weight   int
	cpus     []int
	sets     int
	closed   bool
}

func (g *fakeCPUGroup) SetLimits(capCores float64, weight int, cpus []int) error {
	g.capCores, g.weight, g.cpus = capCores, weight, cpus
	g.sets++
	return nil
}

func (g *fakeCPUGroup) Close() { g.closed = true }

type fakePlatform struct {
	platform.Platform
	groups []*fakeCPUGroup
}

func (p *fakePlatform) NewCPUGroup() (platform.CPUGroup, error) {
	g := &fakeCPUGroup{}
	p.groups = append(p.groups, g)
	return g, nil
}

// testCgroup returns a cgroup below parent with cpu and cpuset controllers.
func testCgroup(fs *filesystem, parent *cgroup, path string) *cgroup {
	c := &cgroup{fs: fs, parent: parent, path: path, children: map[*cgroup]struct{}{}}
	cc := &cpu{c: c}
	cc.maxUSec.Store(math.MaxInt64)
	cc.periodUSec.Store(100000)
	cc.weight.Store(100)
	c.closestCtrls.Store(&ctrlSet{kernel.Cgroup2CPU: cc, kernel.Cgroup2CPUSet: &cpuset{c: c}})
	if parent != nil {
		parent.children[c] = struct{}{}
	}
	return c
}

func setMax(c *cgroup, quota, period int64) {
	cc := cpuOf(c)
	cc.maxUSec.Store(quota)
	cc.periodUSec.Store(period)
}

func setCPUs(c *cgroup, cpus ...uint32) {
	cs := c.closestCtrls.Load()[kernel.Cgroup2CPUSet].(*cpuset)
	b := bitmap.New(8)
	for _, i := range cpus {
		b.Add(i)
	}
	cs.mu.Lock()
	cs.cpus = &b
	cs.mu.Unlock()
}

func TestOwnCPULimits(t *testing.T) {
	c := testCgroup(&filesystem{}, nil, "/c")
	if l := c.ownCPULimits(4); !l.isZero() {
		t.Errorf("defaults = %+v, want none", l)
	}
	setMax(c, 150000, 100000)
	cpuOf(c).weight.Store(39)
	setCPUs(c, 0, 2)
	want := cpuLimits{capCores: 1.5, weight: 2, cpus: []int{0, 2}}
	if l := c.ownCPULimits(4); !l.equal(want) {
		t.Errorf("limits = %+v, want %+v", l, want)
	}
	// All the CPUs are no limit.
	setCPUs(c, 0, 1, 2, 3)
	if l := c.ownCPULimits(4); l.cpus != nil {
		t.Errorf("cpuset of all CPUs = %v, want none", l.cpus)
	}
}

func TestCPUGroupsFollowLimits(t *testing.T) {
	fp := &fakePlatform{}
	k := &kernel.Kernel{Platform: fp}
	fs := &filesystem{k: k}
	root := testCgroup(fs, nil, "")
	pod := testCgroup(fs, root, "/pod")
	ctr := testCgroup(fs, pod, "/pod/ctr")
	plain := testCgroup(fs, pod, "/pod/plain")

	// Nothing set: no group, no policy.
	root.cpuLimitsChanged()
	if len(fp.groups) != 0 || ctr.CPUPolicy().Group != nil {
		t.Fatalf("groups with nothing set: %d", len(fp.groups))
	}
	gen := k.CPUPolicyGenForTest()
	if gen == 0 {
		t.Errorf("policy generation not bumped")
	}

	// The container's cpu.max gets it a group.
	setMax(ctr, 50000, 100000)
	ctr.cpuLimitsChanged()
	if len(fp.groups) != 1 || fp.groups[0].capCores != 0.5 {
		t.Fatalf("groups after cpu.max = %+v", fp.groups)
	}
	g := fp.groups[0]
	if ctr.CPUPolicy().Group != platform.CPUGroup(g) || pod.CPUPolicy().Group != nil || plain.CPUPolicy().Group != nil {
		t.Errorf("only the container has the group")
	}
	if k.CPUPolicyGenForTest() == gen {
		t.Errorf("policy generation not bumped by the write")
	}
	// The cgroup that has a group is not throttled by accounting.
	if ctr.ChargeCPU(time.Second) || ctr.CPUThrottle() != nil {
		t.Errorf("a cgroup with a CPU group is throttled by accounting")
	}

	// A limit on the pod reaches the container's group (the stricter wins) and
	// a child without settings uses the pod's group once it has one.
	setMax(pod, 20000, 100000)
	pod.cpuLimitsChanged()
	if len(fp.groups) != 2 {
		t.Fatalf("groups after pod cpu.max = %d, want 2", len(fp.groups))
	}
	if g.capCores != 0.2 {
		t.Errorf("container cap = %v, want the pod's 0.2", g.capCores)
	}
	if plain.CPUPolicy().Group != platform.CPUGroup(fp.groups[1]) {
		t.Errorf("a child without settings does not use the pod's group")
	}

	// A weight applies without a cap; the cap is still passed along (the
	// platform lets it win).
	setMax(pod, math.MaxInt64, 100000)
	setMax(ctr, math.MaxInt64, 100000)
	cpuOf(ctr).weight.Store(39)
	ctr.cpuLimitsChanged()
	if g.capCores != 0 || g.weight != 2 {
		t.Errorf("container limits after removing cpu.max, weight 39 = cap %v weight %d", g.capCores, g.weight)
	}

	// Removing the last limit keeps the group, without limits.
	cpuOf(ctr).weight.Store(100)
	ctr.cpuLimitsChanged()
	if ctr.CPUPolicy().Group != platform.CPUGroup(g) || g.capCores != 0 || g.weight != 0 || g.closed {
		t.Errorf("group after removing every limit: %+v", g)
	}
	ctr.closeCPUGroup()
	if !g.closed || ctr.CPUPolicy().Group != nil && ctr.CPUPolicy().Group == platform.CPUGroup(g) {
		t.Errorf("group not closed with its cgroup")
	}
}

func TestCPUPolicyCPUs(t *testing.T) {
	k := &kernel.Kernel{}
	fs := &filesystem{k: k}
	pod := testCgroup(fs, nil, "/pod")
	ctr := testCgroup(fs, pod, "/pod/ctr")
	setCPUs(pod, 0, 1, 2)
	setCPUs(ctr, 1, 3)
	if got := ctr.effectiveCPULimits(4).cpus; !slices.Equal(got, []int{1}) {
		t.Errorf("effective cpus = %v, want [1]", got)
	}
	if got := pod.effectiveCPULimits(4).cpus; !slices.Equal(got, []int{0, 1, 2}) {
		t.Errorf("pod effective cpus = %v", got)
	}
}

type wrapPlatform struct{ platform.Platform }

func (w wrapPlatform) Unwrap() platform.Platform { return w.Platform }

func TestCPUGroupsOfLooksThroughWrappers(t *testing.T) {
	fp := &fakePlatform{}
	if _, ok := platform.CPUGroupsOf(wrapPlatform{wrapPlatform{fp}}); !ok {
		t.Errorf("CPUGroupsOf does not unwrap")
	}
	if _, ok := platform.CPUGroupsOf(wrapPlatform{nil}); ok {
		t.Errorf("CPUGroupsOf found groups in a platform without")
	}
}
