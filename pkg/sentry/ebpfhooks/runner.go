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

package ebpfhooks

import (
	"errors"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/metric"
)

// DefectMetric counts program runs aborted as defects (a bug the verifier
// should have excluded, or an exhausted instruction budget); each gives the
// program's deny verdict.
var DefectMetric = metric.MustCreateNewUint64Metric("/ebpf/program_defects", metric.Uint64Metadata{
	Cumulative:  true,
	Sync:        true,
	Description: "Number of eBPF program runs aborted as defects (they count as a deny verdict).",
})

// Verdict is the result of running a hook's effective programs, as
// bpf_prog_run_array_cg returns it.
type Verdict struct {
	// Retval is run_ctx.retval: the value passed in (0, or the original error
	// of getsockopt), replaced by -EPERM when a program returned 0 and no
	// error was set yet, and changed by programs through the context's retval.
	Retval int32

	// Flags is the OR of (ret >> 1) of every program, for the hooks that
	// collect them (egress: BPF_RET_SET_CN, bind: BIND_NO_CAP_NET_BIND_SERVICE
	// and BIND_FORCE_ADDRESS_NO_PORT); zero otherwise.
	Flags uint32

	// Denied is set when at least one program returned 0 (or was aborted as a
	// defect, or its context refused a store).
	Denied bool
}

// Allowed reports whether the hook lets the operation through: no program
// denied it and no error is pending.
func (v Verdict) Allowed() bool { return !v.Denied && v.Retval == 0 }

// BPFRetSetCN is BPF_RET_SET_CN, bit 0 of Flags for egress: tell TCP to
// reduce its window (NET_XMIT_CN / NET_XMIT_DROP).
const BPFRetSetCN = 1 << 0

// runCtx is implemented by contexts a program can change the run's retval
// through (bpf_sockopt.retval, which Linux maps onto bpf_cg_run_ctx.retval):
// the runner hands the current value in before a program and takes it back.
type runCtx interface {
	Retval() int32
	SetRetval(int32)
}

// programCtx is implemented by contexts that must prepare for each program
// (reset the per-run cb scratch, decide whether the packet is linearized).
type programCtx interface {
	BeforeProgram(c *ebpf.Code)
}

// Runner executes programs with the sandbox's virtual-CPU slots and clock.
type Runner struct {
	cpus  *ebpf.CPUSlots
	clock ctx.Clock
	reg   *ebpf.Registry
}

// sandboxRunner is the sandbox's runner, the one holder of the runtime every
// hook site needs: netstack's socket hooks, netlink sockets and xt_bpf
// matches, which are not reached through netstack's hook interface, find it
// here.
var sandboxRunner atomic.Pointer[Runner]

// NewSandboxRunner makes the sandbox's runner and records it for
// SandboxRunner. reg is the sandbox's registry, whose attach counts gate the
// hook sites (Attached); see NewRunner for the other arguments.
func NewSandboxRunner(reg *ebpf.Registry, cpus *ebpf.CPUSlots, clock ctx.Clock) *Runner {
	r := NewRunner(cpus, clock)
	r.reg = reg
	sandboxRunner.Store(r)
	return r
}

// SandboxRunner returns the runner of the sandbox, or nil before the hooks
// are enabled (and without --ebpf).
func SandboxRunner() *Runner { return sandboxRunner.Load() }

// Attached reports whether programs of the attach type are attached anywhere
// in the sandbox: one atomic load, which is all a hook site pays otherwise.
func (r *Runner) Attached(at ebpf.CgroupAttachType) bool {
	return r.reg != nil && r.reg.Attached(at)
}

// NewRunner returns a runner. cpus gives each run its Env.CPU slot (nil is
// slot 0); clock backs bpf_ktime_get_ns and bpf_ktime_get_boot_ns for the
// contexts built by this package, and is the process clock if nil.
func NewRunner(cpus *ebpf.CPUSlots, clock ctx.Clock) *Runner {
	if clock == nil {
		clock = processClock{start: time.Now()}
	}
	return &Runner{cpus: cpus, clock: clock}
}

// Clock returns the clock contexts report.
func (r *Runner) Clock() ctx.Clock { return r.clock }

// processClock is the fallback clock: monotonic time since the runner was
// made, which is what a sandbox without its own clock source can offer.
type processClock struct{ start time.Time }

func (c processClock) MonotonicNS() uint64 { return uint64(time.Since(c.start)) }
func (c processClock) BootNS() uint64      { return uint64(time.Since(c.start)) }

// collectsFlags says whether Linux passes ret_flags to bpf_prog_run_array_cg
// for the attach type: egress (the congestion bit) and the sock_addr hooks
// (bind's flags; the others ignore them, which is the same for the 0..1
// return range the verifier enforces).
func collectsFlags(at ebpf.CgroupAttachType) bool {
	return at == ebpf.CGROUP_INET_EGRESS || at.MatchingProgType() == linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR
}

// RunCgroup runs the effective programs of cg for attach type at over cx, in
// order, and combines their results as bpf_prog_run_array_cg does: the retval
// starts at initRetval; a program that returns 0 sets it to -EPERM unless it
// already holds an error; a defect is a 0. A nil cg, or one with no programs,
// is no verdict (Retval initRetval).
func (r *Runner) RunCgroup(at ebpf.CgroupAttachType, cg Cgroup, cx ctx.Context, initRetval int32) Verdict {
	v := Verdict{Retval: initRetval}
	if cg == nil {
		return v
	}
	l := cg.AcquireEffectiveBPF(at)
	if l == nil {
		return v
	}
	defer l.Release()
	return r.RunProgs(l.Progs(), collectsFlags(at), cx, v)
}

// RunProgs is the loop of bpf_prog_run_array_cg over progs, starting from v.
// Programs without verified code (CGROUP_DEVICE programs are stored, never
// run) are skipped. The caller holds the list progs came from (Acquire) for
// the whole call: that is what keeps the programs and their maps alive.
func (r *Runner) RunProgs(progs []*ebpf.Program, flags bool, cx ctx.Context, v Verdict) Verdict {
	rc, hasRC := cx.(runCtx)
	pc, hasPC := cx.(programCtx)
	for _, p := range progs {
		code := p.Code()
		if code == nil {
			continue
		}
		if hasPC {
			pc.BeforeProgram(code)
		}
		if hasRC {
			rc.SetRetval(v.Retval)
		}
		ret, err := ebpf.Run(code, cx, r.cpus)
		var fret uint32
		switch {
		case err == nil:
			fret = uint32(ret)
		case errors.Is(err, ebpf.ErrDefect):
			DefectMetric.Increment()
		}
		// Any other error (a refused context store) is a deny: fret is 0.
		if hasRC {
			v.Retval = rc.Retval()
		}
		if flags {
			v.Flags |= fret >> 1
			fret &= 1
		}
		if fret == 0 {
			v.Denied = true
			if v.Retval >= 0 || v.Retval < -4095 { // !IS_ERR_VALUE((long)retval)
				v.Retval = -int32(unix.EPERM)
			}
		}
	}
	return v
}

// RunFilter runs one SOCKET_FILTER program (bpf_prog_run_save_cb), which the
// caller keeps alive by holding the list it came from, and returns its result, the number of bytes to keep (0 drops). A defect, a refused
// context store or a program without verified code is 0 for the first two, and
// "keep everything" for the last, which Linux cannot have.
func (r *Runner) RunFilter(p *ebpf.Program, cx ctx.Context) uint32 {
	code := p.Code()
	if code == nil {
		return ^uint32(0)
	}
	if pc, ok := cx.(programCtx); ok {
		pc.BeforeProgram(code)
	}
	ret, err := ebpf.Run(code, cx, r.cpus)
	if err != nil {
		if errors.Is(err, ebpf.ErrDefect) {
			DefectMetric.Increment()
		}
		return 0
	}
	return uint32(ret)
}
