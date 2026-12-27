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
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
)

func newTestRunner() *Runner { return NewRunner(ebpf.NewCPUSlots(2), testClock{}) }

func TestRunCgroupVerdicts(t *testing.T) {
	r := newTestRunner()
	cx := &SockCtx{}
	tests := []struct {
		name   string
		at     ebpf.CgroupAttachType
		progs  []*ebpf.Program
		denied bool
		retval int32
		flags  uint32
	}{
		{"none", ebpf.CGROUP_INET_INGRESS, nil, false, 0, 0},
		{"allow", ebpf.CGROUP_INET_INGRESS, []*ebpf.Program{ret(1)}, false, 0, 0},
		{"deny", ebpf.CGROUP_INET_INGRESS, []*ebpf.Program{ret(0)}, true, -int32(unix.EPERM), 0},
		// AND of the allows: one deny among allows denies, in any position.
		{"allow,deny,allow", ebpf.CGROUP_INET_INGRESS, []*ebpf.Program{ret(1), ret(0), ret(1)}, true, -int32(unix.EPERM), 0},
		{"deny,allow", ebpf.CGROUP_INET_INGRESS, []*ebpf.Program{ret(0), ret(1)}, true, -int32(unix.EPERM), 0},
		// Egress: bit 0 allows, bit 1 is the congestion flag, ORed over the array.
		{"egress 3", ebpf.CGROUP_INET_EGRESS, []*ebpf.Program{ret(3)}, false, 0, BPFRetSetCN},
		{"egress 2 is deny+cn", ebpf.CGROUP_INET_EGRESS, []*ebpf.Program{ret(2)}, true, -int32(unix.EPERM), BPFRetSetCN},
		{"egress 1,3", ebpf.CGROUP_INET_EGRESS, []*ebpf.Program{ret(1), ret(3)}, false, 0, BPFRetSetCN},
		{"egress 0", ebpf.CGROUP_INET_EGRESS, []*ebpf.Program{ret(0)}, true, -int32(unix.EPERM), 0},
		// Ingress passes no flags: only a plain 0 denies.
		{"ingress 2 is not a deny", ebpf.CGROUP_INET_INGRESS, []*ebpf.Program{ret(2)}, false, 0, 0},
		// sock_addr collects the flags (bind's) and masks the allow bit.
		{"bind 3", ebpf.CGROUP_INET4_BIND, []*ebpf.Program{ret(3)}, false, 0, 1},
		{"bind 2", ebpf.CGROUP_INET4_BIND, []*ebpf.Program{ret(2)}, true, -int32(unix.EPERM), 1},
		{"sock create", ebpf.CGROUP_INET_SOCK_CREATE, []*ebpf.Program{ret(1), ret(0)}, true, -int32(unix.EPERM), 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := r.RunCgroup(tc.at, fakeCgroup{tc.at: tc.progs}, cx, 0)
			if v.Denied != tc.denied || v.Retval != tc.retval || v.Flags != tc.flags {
				t.Errorf("verdict %+v, want denied=%v retval=%d flags=%d", v, tc.denied, tc.retval, tc.flags)
			}
			if got, want := v.Allowed(), !tc.denied; got != want {
				t.Errorf("Allowed = %v, want %v", got, want)
			}
		})
	}
}

func TestRunCgroupNilCgroup(t *testing.T) {
	v := newTestRunner().RunCgroup(ebpf.CGROUP_INET_EGRESS, nil, nil, 0)
	if !v.Allowed() {
		t.Errorf("no cgroup: %+v, want allowed", v)
	}
}

// An already-set error is kept: only the first failure decides the errno
// (bpf_prog_run_array_cg: !IS_ERR_VALUE(retval)).
func TestRunCgroupKeepsEarlierError(t *testing.T) {
	r := newTestRunner()
	v := r.RunProgs([]*ebpf.Program{ret(0)}, false, &SockCtx{}, Verdict{Retval: -int32(unix.EACCES)})
	if v.Retval != -int32(unix.EACCES) || !v.Denied {
		t.Errorf("verdict %+v, want EACCES kept and denied", v)
	}
}

func TestRunCgroupSkipsProgramsWithoutCode(t *testing.T) {
	r := newTestRunner()
	// CGROUP_DEVICE programs are stored without verified code and share the
	// slots: they are skipped, not run and not denied.
	devprog := &ebpf.Program{}
	v := r.RunCgroup(ebpf.CGROUP_INET_INGRESS, fakeCgroup{ebpf.CGROUP_INET_INGRESS: {devprog, ret(1)}}, &SockCtx{}, 0)
	if !v.Allowed() {
		t.Errorf("verdict %+v, want allowed", v)
	}
	v = r.RunCgroup(ebpf.CGROUP_INET_INGRESS, fakeCgroup{ebpf.CGROUP_INET_INGRESS: {devprog}}, &SockCtx{}, 0)
	if !v.Allowed() {
		t.Errorf("only a code-less program: %+v, want allowed", v)
	}
}

func TestRunCgroupDefectDenies(t *testing.T) {
	r := newTestRunner()
	// An instruction the verifier never reached is a defect.
	bad := mov64i(0, 1)
	bad.Aux.Seen = false
	prog := program(linux.BPF_PROG_TYPE_CGROUP_SKB, false, bad, exit())
	before := ebpf.DefectCount()
	v := r.RunCgroup(ebpf.CGROUP_INET_INGRESS, fakeCgroup{ebpf.CGROUP_INET_INGRESS: {prog, ret(1)}}, &SockCtx{}, 0)
	if !v.Denied || v.Retval != -int32(unix.EPERM) {
		t.Errorf("verdict %+v, want the deny verdict", v)
	}
	if ebpf.DefectCount() != before+1 {
		t.Errorf("defects %d -> %d, want +1", before, ebpf.DefectCount())
	}
}

// The sockopt retval is the run's retval: programs see the incoming one, may
// change it, and a deny does not override an error a program set.
func TestRunCgroupSockoptRetval(t *testing.T) {
	r := newTestRunner()
	// r2 = ctx.retval; r2 += 0 (kept); ctx.retval = 5 (positive: not an error);
	// return 1.
	setRetval := program(linux.BPF_PROG_TYPE_CGROUP_SOCKOPT, false,
		ctxld(2, 36, ctx.SockoptRetval, ctx.Scalar),
		mov64i(3, 5),
		ctxst(36, 3, ctx.SockoptRetval),
		mov64i(0, 1), exit())
	cx := &SockoptCtx{}
	v := r.RunCgroup(ebpf.CGROUP_GETSOCKOPT, fakeCgroup{ebpf.CGROUP_GETSOCKOPT: {setRetval}}, cx, -int32(unix.ENOENT))
	if v.Retval != 5 || v.Denied {
		t.Errorf("verdict %+v, want retval 5 from the program", v)
	}
	// A denying program after it overrides a non-error retval with -EPERM.
	v = r.RunCgroup(ebpf.CGROUP_GETSOCKOPT, fakeCgroup{ebpf.CGROUP_GETSOCKOPT: {setRetval, ret(0)}}, &SockoptCtx{}, 0)
	if v.Retval != -int32(unix.EPERM) || !v.Denied {
		t.Errorf("verdict %+v, want EPERM", v)
	}
}

func TestNeedsOptval(t *testing.T) {
	plain := program(linux.BPF_PROG_TYPE_CGROUP_SOCKOPT, false, mov64i(0, 1), exit())
	uses := program(linux.BPF_PROG_TYPE_CGROUP_SOCKOPT, false, mov64i(0, 1), exit())
	uses.Code().UsesOptval = true
	at := ebpf.CGROUP_SETSOCKOPT
	if NeedsOptval(fakeCgroup{at: {plain}}, at) || NeedsOptval(nil, at) {
		t.Error("NeedsOptval true without a program that uses optval")
	}
	if !NeedsOptval(fakeCgroup{at: {plain, uses}}, at) {
		t.Error("NeedsOptval false with a program that uses optval")
	}
}
