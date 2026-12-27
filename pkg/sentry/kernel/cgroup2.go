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

package kernel

import (
	"math"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/nsfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sync"
)

// Cgroup2Ctrl represents a supported cgroup v2 controller.
type Cgroup2Ctrl int

const (
	// Cgroup2CPU represents the CPU controller.
	Cgroup2CPU Cgroup2Ctrl = iota
	// Cgroup2Memory represents the memory controller.
	Cgroup2Memory
	// Cgroup2PIDs represents the pids controller.
	Cgroup2PIDs
	// Cgroup2CPUSet represents the cpuset controller.
	Cgroup2CPUSet
	// Cgroup2IO represents the io controller. It stores its settings only.
	Cgroup2IO
	// Cgroup2NumControllers is the total number of cgroup v2 controllers currently supported.
	Cgroup2NumControllers
)

// Cgroup2BPFProgram represents a single cgroup2 eBPF program.
//
// +stateify savable
type Cgroup2BPFProgram struct {
	// Prog represents the program attached at this slot.
	Prog *ebpf.Program

	// Flags is the full set of per-program flags.
	Flags uint32
}

// Cgroup2BPFAttachmentSlot stores a single slot where programs can be attached.
// There is one slot per attachment type.
//
// +stateify savable
type Cgroup2BPFAttachmentSlot struct {
	// Progs represents the programs attached at this slot.
	//
	// Linux uses a linked list here, but since BPF_CGROUP_MAX_PROGS=64,
	// the removal cost shouldn't be too bad.
	Progs []*Cgroup2BPFProgram

	// Flags stores the slot-wide attachment flags for this attachment slot.
	Flags uint8

	// Revision stores the current revision for this attachment slot.
	//
	// To match Linux, the revision reported to userspace is 1 larger than
	// the revision stored here.
	Revision uint64
}

// Cgroup2BPF stores eBPF programs associated with a cgroup2 node.
//
// +stateify savable
type Cgroup2BPF struct {
	// Slots stores the programs slot for each cgroup attachment type.
	Slots [ebpf.MAX_CGROUP_BPF_ATTACH_TYPE]Cgroup2BPFAttachmentSlot
}

// Detach removes a program from the slot of the attach type, as
// __cgroup_bpf_detach and find_detach_entry do (kernel/bpf/cgroup.c, Linux
// a79543c1), and returns it so the caller can drop the reference the cgroup
// held. prog is the program the caller named, or nil. netCapable is
// bpf_net_capable: without the program a flag 0 or override slot can only be
// detached by CAP_NET_ADMIN or CAP_SYS_ADMIN. The caller recomputes the
// effective arrays (WriteBPF does).
func (b *Cgroup2BPF) Detach(at ebpf.CgroupAttachType, prog *ebpf.Program, netCapable bool) (*ebpf.Program, error) {
	slot := &b.Slots[at]
	idx := 0
	if slot.Flags&linux.BPF_F_ALLOW_MULTI == 0 {
		if len(slot.Progs) == 0 {
			return nil, linuxerr.ENOENT
		}
		if slot.Progs[0].Prog != prog && !netCapable {
			return nil, linuxerr.EPERM
		}
	} else {
		// Detaching one of several needs the program.
		if prog == nil {
			return nil, linuxerr.EINVAL
		}
		idx = -1
		for i, p := range slot.Progs {
			if p.Prog == prog {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, linuxerr.ENOENT
		}
	}
	removed := slot.Progs[idx].Prog
	slot.Progs = append(slot.Progs[:idx:idx], slot.Progs[idx+1:]...)
	if len(slot.Progs) == 0 {
		// The last program is gone: the slot's flags reset.
		slot.Flags = 0
	}
	slot.Revision++
	return removed, nil
}

// Cgroup2 is an interface representing a cgroup v2 node.
type Cgroup2 interface {
	// Path returns the root-relative path of the cgroup.
	// Used by procfs.
	Path() string

	// ReadControl implements background accessible reading for cgroup v2 control files.
	ReadControl(ctx context.Context, name string) (string, error)

	// WriteControl implements background accessible writing for cgroup v2 control files.
	WriteControl(ctx context.Context, name string, val string) error

	// PathFrom returns the path of the cgroup relative to nsRoot, following
	// Linux's cgroup_path_ns() semantics: the result always starts with '/',
	// and contains leading "/.." components if the cgroup is not a descendant
	// of nsRoot. Used by procfs for cgroup namespace path virtualization.
	PathFrom(nsRoot Cgroup2) string

	// The following are used by clone() and CreateProcess().
	// CanEnter checks if a task can enter the cgroup.
	CanEnter(ctx context.Context, t *Task) (func(), func(), error)

	// Exit removes a task from a cgroup.
	// Called by exiting tasks.
	Exit(ctx context.Context, t *Task)

	// Called by clone() to check permissions for CLONE_CGROUP_INTO. ns is
	// the forking task's cgroup namespace.
	CanCloneInto(ctx context.Context, creds *auth.Credentials, ns *CgroupNamespace) error

	// KillSeq returns the kill sequence number of the cgroup.
	// It helps prevent fork()s racing with cgroup.kill.
	KillSeq() uint64

	// ApplyFreezeCreditDelta adjusts this cgroup's freeze-credit counter
	// by delta, self-acquiring its lock. Caller must pass the cgroup a
	// prior applyFreezeSigLocked/resolveFreezeCreditSigLocked returned.
	ApplyFreezeCreditDelta(ctx context.Context, delta FreezeCreditDelta)

	// Deleted returns true if the cgroup has been deleted.
	Deleted() bool

	// ChargeCPU accounts d of CPU time used by a task of the cgroup to its cpu
	// controller and the ancestors' (cpu.max). It returns whether the cgroup is
	// now throttled. Called by the CPU clock ticker, so it must not block.
	ChargeCPU(d time.Duration) bool

	// CPUCharging returns how the CPU time of the cgroup's tasks is limited:
	// throttle is whether a cpu.max quota of the cgroup or an ancestor is
	// enforced by ChargeCPU; group is the platform CPU group (job) of the
	// closest cgroup that has one, or nil.
	CPUCharging() (throttle bool, group platform.CPUGroup)

	// NoteCPUCharge adds host CPU time a task of the cgroup used, measured
	// with host clocks, to its cpu.stat (ADR 0064, 0065): app is the time of
	// the platform's processes (user_usec), sentry its share of the Sentry's
	// (system_usec), wall the run time ADR 0061 charges instead (shown only),
	// errs the failed clock reads. The tick samples of such a task are taken
	// out with ExcludeCPUSample.
	NoteCPUCharge(app, sentry, wall time.Duration, errs int64)

	// ExcludeCPUSample takes a tick sample of a task whose CPU time is
	// counted by NoteCPUCharge out of the cgroup's usage.
	ExcludeCPUSample(user, sys time.Duration)

	// CPUThrottle returns a channel that is closed when the cgroup stops being
	// throttled by cpu.max, or nil if it is not throttled.
	CPUThrottle() <-chan struct{}

	// CPUPolicy returns the CPU limits that apply to the tasks of the
	// cgroup, including the ones inherited from its ancestors.
	CPUPolicy() Cgroup2CPUPolicy

	// UnenforcedWarnings returns, once per cgroup, a line for each setting of
	// the cgroup that is stored but not enforced (see task_warn.go), or nil.
	UnenforcedWarnings() []string

	// NoteCPUGroupStuck counts a task whose address space could not join the
	// cgroup's CPU group because it is in another one (cpu.stat nr_job_stuck).
	NoteCPUGroupStuck()

	// NoteCPUGroupError records why the platform refused to join or limit the
	// cgroup's CPU group (cpu.stat job_error, shown only when set).
	NoteCPUGroupError(msg string)

	// IfBPF runs f if the cgroup has eBPF filters present.
	//
	// f may access the eBPF structure as read-only.
	IfBPF(f func(*Cgroup2BPF))

	// WriteBPF initializes the cgroup's eBPF filter structure if it
	// is not present, then runs f.
	//
	// f may access the eBPF structure for reading or writing, or its
	// ancestors' eBPF structures for reading.
	//
	// If an eBPF structure was not present, and f returns an error,
	// the initialization of the eBPF structure is not applied.
	//
	// WriteBPF returns the error returned by f.
	WriteBPF(f func(*Cgroup2BPF, []*Cgroup2BPF) error) error

	// AcquireEffectiveBPF returns the programs that run for the cgroup and
	// attach type: its own and the ones inherited from its ancestors (ADR
	// 0079, kernel/bpf/cgroup.c compute_effective_progs), or nil if there are
	// none. The list is immutable and the caller must Release it when its run
	// is over: until then, detaching or replacing the programs, or removing the
	// cgroup, does not free them or their maps. Cost: one atomic load and one
	// atomic add. It is nil without --ebpf. The list holds every attached
	// program, also the ones the Sentry only stores (CGROUP_DEVICE, programs
	// without verified code): the runner skips those.
	AcquireEffectiveBPF(at ebpf.CgroupAttachType) *ebpf.ProgList
}

// Cgroup2CPUPolicy is what a cgroup asks of the platform and the scheduler
// for its tasks.
type Cgroup2CPUPolicy struct {
	// Group is the platform CPU group the tasks' address spaces must join, or
	// nil.
	Group platform.CPUGroup

	// CPUs is the set of CPUs the tasks may run on (cpuset.cpus.effective),
	// or nil for no restriction.
	CPUs []int
}

// Cgroup2FS is the public interface to cgroup2fs.
type Cgroup2FS interface {
	// EverMounted returns true if the filesystem has ever been mounted.
	EverMounted() bool

	// RootCgroup returns the root cgroup v2 node.
	RootCgroup() Cgroup2

	// FindCgroup returns the cgroup v2 node at the specified root-relative path.
	FindCgroup(ctx context.Context, path string) (Cgroup2, error)

	// LockTree locks the cgroup2fs tree for writing.
	LockTree()
	// UnlockTree is the inverse of LockTree.
	UnlockTree()
	// RLockTree locks the cgroup2fs tree for reading.
	RLockTree()
	// RUnlockTree is the inverse of RLockTree.
	RUnlockTree()

	// StealControllerLocked transfers ownership of the controller
	// away from the v2 hierarchy if a v1 hierarchy mounts it. Callers
	// must have called LockTree, and must not hold CgroupRegistry.mu:
	// the implementation acquires cgroup2fs task locks, which may not
	// be taken under the (leaf) registry mutex.
	StealControllerLocked(ctx context.Context, cType Cgroup2Ctrl) error
	// ReturnControllerLocked returns ownership of the controller
	// to the v2 hierarchy when a v1 hierarchy unmounts it. The locking
	// preconditions of StealControllerLocked apply.
	ReturnControllerLocked(ctx context.Context, cType Cgroup2Ctrl)
}

// AddCPUThrottled adds delta to the number of throttled cpu controllers. The
// cpu controller calls it when a cgroup starts (+1) or stops (-1) being
// throttled.
func (k *Kernel) AddCPUThrottled(delta int32) {
	k.cpuThrottled.Add(delta)
}

// BumpCPUPolicy tells the tasks that a cgroup's CPU policy changed; they apply
// it when they next return to application code.
func (k *Kernel) BumpCPUPolicy() {
	k.cpuPolicyGen.Add(1)
}

// Cgroup2FS returns the cgroup v2 filesystem singleton.
func (k *Kernel) Cgroup2FS() Cgroup2FS {
	return k.cgroupRegistry.v2fs.Impl().(Cgroup2FS)
}

// SetCgroup2 sets the cgroup v2 node for the task t.
func (t *Task) SetCgroup2(node Cgroup2) {
	t.cgroup2Mu.Lock()
	defer t.cgroup2Mu.Unlock()
	t.cgroup2 = node
	t.cpuPolicyDirty.Store(true)
}

// Cgroup2 returns t's cgroup v2 node.
func (t *Task) Cgroup2() Cgroup2 {
	t.cgroup2Mu.Lock()
	defer t.cgroup2Mu.Unlock()
	return t.cgroup2
}

// GetCgroup2NodeFromFD returns the cgroup v2 node associated with the cgroupFD.
// If the cgroupFD is not valid, returns an error.
func (t *Task) GetCgroup2NodeFromFD(cgroupFD uint64) (Cgroup2, error) {
	if cgroupFD > math.MaxInt32 {
		return nil, linuxerr.EINVAL
	}
	cgroupFile := t.GetFile(int32(cgroupFD))
	if cgroupFile == nil {
		return nil, linuxerr.EBADF
	}
	defer cgroupFile.DecRef(t)

	d, ok := cgroupFile.VirtualDentry().Dentry().Impl().(*kernfs.Dentry)
	if !ok {
		return nil, linuxerr.EBADF
	}
	if cgroupFile.VirtualDentry().Dentry().IsDead() {
		return nil, linuxerr.ENOENT
	}
	c, ok := d.Inode().(Cgroup2)
	if !ok {
		return nil, linuxerr.EBADF
	}

	return c, nil
}

// GetCgroup2Entry returns the cgroup v2 entry if cgroup v2 is mounted. The
// cgroup path is expressed relative to the root of readerNS, the cgroup
// namespace of the task reading the entry. If readerNS is nil (e.g. for
// background contexts), the absolute path is used.
func (t *Task) GetCgroup2Entry(readerNS *CgroupNamespace) *TaskCgroupEntry {
	var path string
	if c := t.Cgroup2(); c != nil {
		if readerNS != nil {
			path = c.PathFrom(readerNS.Root())
		} else {
			path = c.Path()
		}
		if c.Deleted() {
			path += " (deleted)"
		}
	}
	if path == "" {
		path = "/"
	}
	return &TaskCgroupEntry{
		HierarchyID: 0,
		Path:        path,
	}
}

// CgroupNamespace represents a cgroup namespace. A cgroup namespace
// virtualizes the view of a task's cgroups: paths in /proc/<pid>/cgroup are
// shown relative to the namespace root, and cgroup2 mounts created from
// within the namespace are rooted at the namespace root.
//
// +stateify savable
type CgroupNamespace struct {
	// root is the cgroup2 node this namespace is rooted at. It was the
	// creating task's cgroup at the time the namespace was created, and does
	// not change even if that task subsequently migrates. Immutable.
	root Cgroup2

	// userns is the user namespace that owns this cgroup namespace. Immutable.
	userns *auth.UserNamespace

	// mu protects inode.
	mu sync.Mutex `state:"nosave"`

	// inode is the nsfs inode backing /proc/<pid>/ns/cgroup for this
	// namespace. It also holds this namespace's reference count.
	// +checklocks:mu
	inode *nsfs.Inode
}

// newCgroupNamespace creates a new cgroup namespace rooted at root and owned
// by userns.
func newCgroupNamespace(root Cgroup2, userns *auth.UserNamespace) *CgroupNamespace {
	return &CgroupNamespace{
		root:   root,
		userns: userns,
	}
}

// NewCgroupNamespace creates a new cgroup namespace rooted at root and owned
// by userns, along with its backing nsfs inode. The returned namespace holds
// one reference, owned by the caller.
func (k *Kernel) NewCgroupNamespace(ctx context.Context, root Cgroup2, userns *auth.UserNamespace) *CgroupNamespace {
	ns := newCgroupNamespace(root, userns)
	ns.SetInode(nsfs.NewInode(ctx, k.nsfsMount, ns))
	return ns
}

// Root returns the cgroup2 node this namespace is rooted at.
func (ns *CgroupNamespace) Root() Cgroup2 {
	return ns.root
}

// UserNamespace returns the user namespace that owns this cgroup namespace.
func (ns *CgroupNamespace) UserNamespace() *auth.UserNamespace {
	return ns.userns
}

// Type implements vfs.Namespace.Type.
func (ns *CgroupNamespace) Type() string {
	return "cgroup"
}

// Destroy implements vfs.Namespace.Destroy.
func (ns *CgroupNamespace) Destroy(ctx context.Context) {}

// SetInode sets the nsfs inode of the cgroup namespace.
func (ns *CgroupNamespace) SetInode(inode *nsfs.Inode) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.inode = inode
}

// GetInode returns the nsfs inode associated with the cgroup namespace.
func (ns *CgroupNamespace) GetInode() *nsfs.Inode {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	return ns.inode
}

// IncRef increments the namespace's reference count.
func (ns *CgroupNamespace) IncRef() {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.inode.IncRef()
}

// DecRef decrements the namespace's reference count.
func (ns *CgroupNamespace) DecRef(ctx context.Context) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.inode.DecRef(ctx)
}

// CgroupNamespace returns the task's cgroup namespace.
func (t *Task) CgroupNamespace() *CgroupNamespace {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cgroupns
}

// GetCgroupNamespace takes a reference on the task's cgroup namespace and
// returns it. It returns nil if the task has exited.
func (t *Task) GetCgroupNamespace() *CgroupNamespace {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cgroupns != nil {
		t.cgroupns.IncRef()
	}
	return t.cgroupns
}

// CPUPolicyGenForTest returns the generation of the cgroup CPU policies.
func (k *Kernel) CPUPolicyGenForTest() uint64 {
	return k.cpuPolicyGen.Load()
}

// CPUThrottledForTest returns the number of throttled cpu controllers.
func (k *Kernel) CPUThrottledForTest() int32 {
	return k.cpuThrottled.Load()
}
