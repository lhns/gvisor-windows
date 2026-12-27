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

package verifier

// Tests of the main pass over scalars (ADR 0080 stage 2a). Every expectation
// is derived from the a79543c1 source by hand: the verdict and errno, a log
// substring, and the processed count where the path is unambiguous. None
// depends on the stubbed precision machinery: a program that passes pass 0
// of the source passes here with the same count.

import (
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

func aluK(op uint8, dst uint8, imm int32) insn { return raw(ebpf.ClassALU64|op, dst, 0, 0, imm) }
func aluX(op uint8, dst, src uint8) insn {
	return raw(ebpf.ClassALU64|op|ebpf.SrcX, dst, src, 0, 0)
}
func alu32K(op uint8, dst uint8, imm int32) insn { return raw(ebpf.ClassALU|op, dst, 0, 0, imm) }
func mov32K(dst uint8, imm int32) insn            { return alu32K(ebpf.OpMOV, dst, imm) }
func mov32X(dst, src uint8) insn {
	return raw(ebpf.ClassALU|ebpf.OpMOV|ebpf.SrcX, dst, src, 0, 0)
}
func negR(dst uint8) insn { return raw(ebpf.ClassALU64|ebpf.OpNEG, dst, 0, 0, 0) }
func jmpX(op uint8, dst, src uint8, off int16) insn {
	return raw(ebpf.ClassJMP|op|ebpf.SrcX, dst, src, off, 0)
}
func jmp32K(op uint8, dst uint8, imm int32, off int16) insn {
	return raw(ebpf.ClassJMP32|op, dst, 0, off, imm)
}

type verdict struct {
	res *Result
	log string
	err error
}

func verify(t *testing.T, typ linux.BPFProgramType, attach linux.BPFAttachType, insns []insn) verdict {
	t.Helper()
	req := &Request{Type: typ, ExpectedAttach: attach, Insns: insns, LogLevel: 1, LogSize: 1 << 16}
	res, log, err := Verify(req)
	return verdict{res, string(log), err}
}

// vsock is a program type whose R0 range is [0, 1] (return_retval_range).
func vsock(t *testing.T, insns []insn) verdict {
	t.Helper()
	return verify(t, linux.BPF_PROG_TYPE_CGROUP_SOCK, linux.BPF_CGROUP_INET_SOCK_CREATE, insns)
}

// vfilter is a program type with no R0 range (the default of the switch).
func vfilter(t *testing.T, insns []insn) verdict {
	t.Helper()
	return verify(t, linux.BPF_PROG_TYPE_SOCKET_FILTER, 0, insns)
}

var processedRE = regexp.MustCompile(`^processed (\d+) insns \(limit 0\) max_states_per_insn \d+ total_states \d+ peak_states \d+ mark_read 0\n$`)

func (v verdict) accept(t *testing.T, processed int) {
	t.Helper()
	if v.err != nil {
		t.Fatalf("rejected: %v\nlog: %s", v.err, v.log)
	}
	m := processedRE.FindStringSubmatch(v.log)
	if m == nil {
		t.Fatalf("log is not the success line: %q", v.log)
	}
	if n, _ := strconv.Atoi(m[1]); n != processed {
		t.Errorf("log says processed %d, want %d", n, processed)
	}
	if v.res == nil || int(v.res.Processed) != processed {
		t.Errorf("Result.Processed = %v, want %d", v.res, processed)
	}
}

func (v verdict) reject(t *testing.T, want error, logHas string) {
	t.Helper()
	if v.err == nil {
		t.Fatalf("accepted, want %v (%q)", want, logHas)
	}
	if !errors.Is(v.err, want) && v.err != want {
		t.Errorf("error = %v, want %v\nlog: %s", v.err, want, v.log)
	}
	if logHas != "" && !strings.Contains(v.log, logHas) {
		t.Errorf("log %q does not contain %q", v.log, logHas)
	}
}

func (v verdict) seen(t *testing.T, want ...bool) {
	t.Helper()
	if v.res == nil || v.res.Code == nil {
		t.Fatalf("no code in the result")
	}
	for i, w := range want {
		if got := v.res.Code.Insns[i].Aux.Seen; got != w {
			t.Errorf("insn %d: Seen = %v, want %v", i, got, w)
		}
	}
}

func TestFlowStraightLine(t *testing.T) {
	vfilter(t, prog(movImm(0, 0), exit())).accept(t, 2)
	vfilter(t, prog(movImm(1, 7), movReg(0, 1), addImm(0, 1), exit())).accept(t, 4)
	// LD_IMM64 is one processed instruction; its second slot is seen too.
	v := vfilter(t, prog(ldimm64(0, 0, 0x1122334455667788), exit()))
	v.accept(t, 2)
	v.seen(t, true, true, true)
}

func TestFlowDeadBranchesByConstants(t *testing.T) {
	// bpf_compute_const_regs + bpf_prune_dead_branches: r1 == 5 is always
	// taken, so the fall-through code (an uninitialised read) is dead.
	taken := prog(
		movImm(1, 5),
		jImm(ebpf.OpJEQ, 1, 5, 2),
		movReg(0, 9),
		exit(),
		movImm(0, 0),
		exit())
	v := vfilter(t, taken)
	v.accept(t, 4)
	v.seen(t, true, true, false, false, true, true)
	if taken[1].Code != ebpf.ClassJMP|ebpf.OpJEQ {
		t.Errorf("the caller's program was rewritten")
	}

	// Never taken: the target is dead.
	notTaken := prog(
		movImm(1, 5),
		jImm(ebpf.OpJNE, 1, 5, 2),
		movImm(0, 0),
		exit(),
		movReg(0, 9),
		exit())
	v = vfilter(t, notTaken)
	v.accept(t, 4)
	v.seen(t, true, true, true, true, false, false)

	// JMP32 compares the low halves, sign-extended: w1 = 0x80000000 is
	// negative as an s32.
	jmp32 := prog(
		mov32K(1, math.MinInt32),
		jmp32K(ebpf.OpJSLT, 1, 0, 2),
		movReg(0, 9),
		exit(),
		movImm(0, 0),
		exit())
	vfilter(t, jmp32).accept(t, 4)
	// JMP: r1 is 0x80000000 (zero-extended), not negative.
	jmp64 := prog(
		mov32K(1, math.MinInt32),
		jImm(ebpf.OpJSLT, 1, 0, 2),
		movImm(0, 0),
		exit(),
		movReg(0, 9),
		exit())
	vfilter(t, jmp64).accept(t, 4)

	// The jump is live when the register is not a constant on all paths.
	live := prog(
		negR(1),
		jImm(ebpf.OpJGT, 1, 10, 2),
		movImm(0, 0),
		exit(),
		movReg(0, 8),
		exit())
	vfilter(t, live).reject(t, linuxerr.EACCES, "R8 !read_ok")
}

func TestFlowDiamondJoin(t *testing.T) {
	// r2 is 0 or 1 at the join: [0, 1] passes the range of CGROUP_SOCK.
	// Both paths reach insn 4: one joined state, processed once.
	v := vsock(t, prog(
		negR(1),
		movImm(2, 0),
		jImm(ebpf.OpJGT, 1, 10, 1),
		movImm(2, 1),
		movReg(0, 2),
		exit()))
	v.accept(t, 6)

	// The same with r2 in {0, 2}: the join (and each path) is out of range.
	vsock(t, prog(
		negR(1),
		movImm(2, 0),
		jImm(ebpf.OpJGT, 1, 10, 1),
		movImm(2, 2),
		movReg(0, 2),
		exit())).reject(t, linuxerr.EINVAL, "should have been in [0, 1]")

	// A register written on one path only is unreadable after the join.
	vsock(t, prog(
		negR(1),
		jImm(ebpf.OpJGT, 1, 10, 1),
		movImm(6, 1),
		movReg(0, 6),
		exit())).reject(t, linuxerr.EACCES, "R6 !read_ok")

	// The error is on the taken path only: both paths are explored.
	vsock(t, prog(
		negR(1),
		jImm(ebpf.OpJGT, 1, 10, 2),
		movImm(0, 0),
		exit(),
		movReg(0, 8),
		exit())).reject(t, linuxerr.EACCES, "R8 !read_ok")
}

func TestFlowBranchRefinement(t *testing.T) {
	// Fall-through of "r1 > 1" has r1 in [0, 1].
	vsock(t, prog(
		negR(1),
		jImm(ebpf.OpJGT, 1, 1, 2),
		movReg(0, 1),
		exit(),
		movImm(0, 0),
		exit())).accept(t, 6)

	// The taken path of "r1 <= 1" is the wrong one.
	vsock(t, prog(
		negR(1),
		jImm(ebpf.OpJLE, 1, 1, 2),
		movReg(0, 1),
		exit(),
		movImm(0, 0),
		exit())).reject(t, linuxerr.EINVAL, "R0 has unknown scalar value should have been in [0, 1]")

	// No refinement at all.
	vsock(t, prog(negR(1), movReg(0, 1), exit())).
		reject(t, linuxerr.EINVAL, "At program exit the register R0 has unknown scalar value should have been in [0, 1]")

	// Masking bounds the value: tnum and range.
	vsock(t, prog(negR(1), aluK(ebpf.OpAND, 1, 1), movReg(0, 1), exit())).accept(t, 4)
	vsock(t, prog(negR(1), aluK(ebpf.OpAND, 1, 7), movReg(0, 1), exit())).
		reject(t, linuxerr.EINVAL, "R0 has smin=0 smax=7 should have been in [0, 1]")

	// JMP32 refines the low half; the 32-bit mov zero-extends it.
	vsock(t, prog(
		negR(1),
		jmp32K(ebpf.OpJGT, 1, 1, 2),
		mov32X(0, 1),
		exit(),
		movImm(0, 0),
		exit())).accept(t, 6)
	// A 64-bit copy keeps the upper half unknown.
	vsock(t, prog(
		negR(1),
		jmp32K(ebpf.OpJGT, 1, 1, 2),
		movReg(0, 1),
		exit(),
		movImm(0, 0),
		exit())).reject(t, linuxerr.EINVAL, "should have been in [0, 1]")

	// Register-register: the equal path knows r1 == r2 == 5.
	cmp := func(op uint8) []insn {
		return prog(
			negR(1),
			movImm(2, 5),
			jmpX(ebpf.OpJNE, 1, 2, 3),
			aluX(op, 1, 2),
			movReg(0, 1),
			exit(),
			movImm(0, 0),
			exit())
	}
	vsock(t, cmp(ebpf.OpSUB)).accept(t, 8)
	vsock(t, cmp(ebpf.OpADD)).reject(t, linuxerr.EINVAL, "R0 has smin=10 smax=10 should have been in [0, 1]")
}

func TestFlowReturnCodes(t *testing.T) {
	ret := func(v int32) []insn { return prog(movImm(0, v), exit()) }
	const rangeMsg = "At program exit the register R0 has "
	for _, c := range []struct {
		name   string
		typ    linux.BPFProgramType
		attach linux.BPFAttachType
		ok     []int32
		bad    []int32
		lo, hi int
	}{
		{"cgroup_sock", linux.BPF_PROG_TYPE_CGROUP_SOCK, linux.BPF_CGROUP_INET_SOCK_CREATE, []int32{0, 1}, []int32{2, -1}, 0, 1},
		{"sock_ops", linux.BPF_PROG_TYPE_SOCK_OPS, linux.BPF_CGROUP_SOCK_OPS, []int32{0, 1}, []int32{2}, 0, 1},
		{"cgroup_device", linux.BPF_PROG_TYPE_CGROUP_DEVICE, linux.BPF_CGROUP_DEVICE, []int32{0, 1}, []int32{2}, 0, 1},
		{"cgroup_sysctl", linux.BPF_PROG_TYPE_CGROUP_SYSCTL, linux.BPF_CGROUP_SYSCTL, []int32{0, 1}, []int32{2}, 0, 1},
		{"cgroup_sockopt", linux.BPF_PROG_TYPE_CGROUP_SOCKOPT, linux.BPF_CGROUP_GETSOCKOPT, []int32{0, 1}, []int32{2}, 0, 1},
		{"skb ingress", linux.BPF_PROG_TYPE_CGROUP_SKB, linux.BPF_CGROUP_INET_INGRESS, []int32{0, 1}, []int32{2, 3}, 0, 1},
		{"skb egress", linux.BPF_PROG_TYPE_CGROUP_SKB, linux.BPF_CGROUP_INET_EGRESS, []int32{0, 1, 2, 3}, []int32{4}, 0, 3},
		{"addr bind4", linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_CGROUP_INET4_BIND, []int32{0, 1, 2, 3}, []int32{4}, 0, 3},
		{"addr bind6", linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_CGROUP_INET6_BIND, []int32{3}, []int32{-1}, 0, 3},
		{"addr connect4", linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_CGROUP_INET4_CONNECT, []int32{0, 1}, []int32{2}, 0, 1},
		{"addr recvmsg4", linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_CGROUP_UDP4_RECVMSG, []int32{1}, []int32{0, 2}, 1, 1},
		{"addr getpeername6", linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_CGROUP_INET6_GETPEERNAME, []int32{1}, []int32{0}, 1, 1},
		{"addr getsockname4", linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_CGROUP_INET4_GETSOCKNAME, []int32{1}, []int32{3}, 1, 1},
	} {
		for _, v := range c.ok {
			verify(t, c.typ, c.attach, ret(v)).accept(t, 2)
		}
		for _, v := range c.bad {
			msg := rangeMsg + "smin=" + strconv.Itoa(int(v)) + " smax=" + strconv.Itoa(int(v)) +
				" should have been in [" + strconv.Itoa(c.lo) + ", " + strconv.Itoa(c.hi) + "]"
			verify(t, c.typ, c.attach, ret(v)).reject(t, linuxerr.EINVAL, msg)
		}
		if t.Failed() {
			t.Logf("case %s", c.name)
		}
	}
	// Types without a range (the default of return_retval_range): anything.
	for _, typ := range []linux.BPFProgramType{
		linux.BPF_PROG_TYPE_SOCKET_FILTER, linux.BPF_PROG_TYPE_SCHED_CLS, linux.BPF_PROG_TYPE_SCHED_ACT,
		linux.BPF_PROG_TYPE_XDP, linux.BPF_PROG_TYPE_TRACEPOINT, linux.BPF_PROG_TYPE_KPROBE,
	} {
		verify(t, typ, 0, ret(12345)).accept(t, 2)
		verify(t, typ, 0, ret(-7)).accept(t, 2)
	}
	// A pointer is returned as it is when there is no range, else it is no
	// known value (R1 is the context).
	vfilter(t, prog(movReg(0, 1), exit())).accept(t, 2)
	vsock(t, prog(movReg(0, 1), exit())).
		reject(t, linuxerr.EINVAL, "At program exit the register R0 is not a known value (ctx)")
	// R0 has to be written first, whatever the type.
	vfilter(t, prog(exit())).reject(t, linuxerr.EACCES, "R0 !read_ok")
	vsock(t, prog(exit())).reject(t, linuxerr.EACCES, "R0 !read_ok")
}

func TestFlowRegisterChecks(t *testing.T) {
	vfilter(t, prog(movReg(0, 9), exit())).reject(t, linuxerr.EACCES, "R9 !read_ok")
	vfilter(t, prog(movImm(0, 0), addImm(0, 1), aluX(ebpf.OpADD, 0, 7), exit())).
		reject(t, linuxerr.EACCES, "R7 !read_ok")
	vfilter(t, prog(movImm(0, 0), jmpX(ebpf.OpJEQ, 0, 5, 0), exit())).
		reject(t, linuxerr.EACCES, "R5 !read_ok")
	vfilter(t, prog(movImm(0, 0), jImm(ebpf.OpJEQ, 4, 0, 0), exit())).
		reject(t, linuxerr.EACCES, "R4 !read_ok")
	// The frame pointer is read-only.
	vfilter(t, prog(movImm(10, 0), movImm(0, 0), exit())).
		reject(t, linuxerr.EACCES, "frame pointer is read only")
	vfilter(t, prog(addImm(10, 8), movImm(0, 0), exit())).
		reject(t, linuxerr.EACCES, "frame pointer is read only")
	vfilter(t, prog(negR(10), movImm(0, 0), exit())).
		reject(t, linuxerr.EACCES, "frame pointer is read only")
	// R1..R9 other than R1 are uninitialised at entry; R1 is the context.
	vfilter(t, prog(movReg(2, 1), movImm(0, 0), exit())).accept(t, 3)
	// Registers hold their values across a join.
	vfilter(t, prog(
		movImm(6, 3),
		negR(1),
		jImm(ebpf.OpJGT, 1, 2, 1),
		movImm(7, 1),
		movImm(0, 0),
		exit())).accept(t, 6)
}

func TestFlowALU(t *testing.T) {
	// Division by an immediate zero is rejected, by a register it is not.
	vfilter(t, prog(movImm(1, 5), aluK(ebpf.OpDIV, 1, 0), movImm(0, 0), exit())).
		reject(t, linuxerr.EINVAL, "div by zero")
	vfilter(t, prog(movImm(1, 5), aluK(ebpf.OpMOD, 1, 0), movImm(0, 0), exit())).
		reject(t, linuxerr.EINVAL, "div by zero")
	vfilter(t, prog(movImm(1, 5), alu32K(ebpf.OpDIV, 1, 0), movImm(0, 0), exit())).
		reject(t, linuxerr.EINVAL, "div by zero")
	vfilter(t, prog(movImm(1, 5), movImm(2, 0), aluX(ebpf.OpDIV, 1, 2), movImm(0, 0), exit())).accept(t, 5)
	vfilter(t, prog(movImm(1, 5), movImm(2, 0), aluX(ebpf.OpMOD, 1, 2), movImm(0, 0), exit())).accept(t, 5)
	vfilter(t, prog(movImm(1, 5), aluK(ebpf.OpDIV, 1, 2), movImm(0, 0), exit())).accept(t, 4)
	// Shifts by a constant out of range.
	vfilter(t, prog(movImm(1, 1), aluK(ebpf.OpLSH, 1, 64), movImm(0, 0), exit())).
		reject(t, linuxerr.EINVAL, "invalid shift 64")
	vfilter(t, prog(movImm(1, 1), aluK(ebpf.OpRSH, 1, -1), movImm(0, 0), exit())).
		reject(t, linuxerr.EINVAL, "invalid shift -1")
	vfilter(t, prog(movImm(1, 1), alu32K(ebpf.OpARSH, 1, 32), movImm(0, 0), exit())).
		reject(t, linuxerr.EINVAL, "invalid shift 32")
	vfilter(t, prog(movImm(1, 1), aluK(ebpf.OpLSH, 1, 63), alu32K(ebpf.OpRSH, 1, 31), movImm(0, 0), exit())).accept(t, 5)

	// Constants fold through the scalar domain: 3 * 4 - 12 == 0.
	vsock(t, prog(movImm(0, 3), aluK(ebpf.OpMUL, 0, 4), addImm(0, -12), exit())).accept(t, 4)
	vsock(t, prog(movImm(0, 3), aluK(ebpf.OpMUL, 0, 4), addImm(0, -11), exit())).
		reject(t, linuxerr.EINVAL, "smin=1 smax=1")
	// 32-bit ALU zero-extends: w0 = -1 is 0xffffffff.
	vsock(t, prog(mov32K(0, -1), aluK(ebpf.OpRSH, 0, 32), exit())).accept(t, 3)
	vsock(t, prog(mov32K(0, -1), exit())).reject(t, linuxerr.EINVAL, "smin=4294967295 smax=4294967295")
	// MOV imm 64 sign-extends.
	vsock(t, prog(movImm(0, -1), exit())).reject(t, linuxerr.EINVAL, "smin=-1 smax=-1")
	// NEG of the context pointer gives an unknown scalar (allow_ptr_leaks).
	vsock(t, prog(negR(1), aluK(ebpf.OpAND, 1, 1), movReg(0, 1), exit())).accept(t, 4)
}

func TestFlowSourceCodeUnchanged(t *testing.T) {
	// The verifier works on a copy: the caller's instructions stay as they are.
	insns := prog(movImm(1, 5), jImm(ebpf.OpJEQ, 1, 5, 2), movReg(0, 9), exit(), movImm(0, 0), exit())
	orig := append([]insn(nil), insns...)
	vfilter(t, insns).accept(t, 4)
	for i := range insns {
		if insns[i] != orig[i] {
			t.Errorf("insn %d changed: %+v -> %+v", i, orig[i], insns[i])
		}
	}
}

func TestFlowNotYet(t *testing.T) {
	// A back-edge on a live path is stage 3.
	loop := prog(movImm(0, 0), addImm(0, 1), jImm(ebpf.OpJLT, 0, 10, -2), exit())
	vfilter(t, loop).reject(t, ErrLoopsNotImplemented, "")
	// A loop whose back-edge is a dead branch is pruned first (const_fold).
	vfilter(t, prog(movImm(0, 0), movImm(1, 1), jImm(ebpf.OpJEQ, 1, 2, -2), exit())).accept(t, 4)

	// What needs pointer typing is chunk 2.
	ldx := raw(ebpf.ClassLDX|ebpf.ModeMEM|ebpf.SizeW, 0, 1, 0, 0)
	stx := raw(ebpf.ClassSTX|ebpf.ModeMEM|ebpf.SizeW, 10, 0, -4, 0)
	for name, p := range map[string][]insn{
		"ldx":      prog(ldx, exit()),
		"stx":      prog(movImm(0, 0), stx, exit()),
		"ptr add":  prog(addImm(1, 8), movImm(0, 0), exit()),
		"ptr jmp":  prog(jImm(ebpf.OpJEQ, 1, 0, 0), movImm(0, 0), exit()),
		"call":     prog(call(7), exit()),
		"ld abs":   prog(raw(ebpf.ClassLD|ebpf.ModeABS|ebpf.SizeW, 0, 0, 0, 0), exit()),
		"fp store": prog(movImm(0, 0), raw(ebpf.ClassST|ebpf.ModeMEM|ebpf.SizeW, 10, 0, -4, 1), exit()),
	} {
		v := verify(t, linux.BPF_PROG_TYPE_SOCKET_FILTER, 0, p)
		if !errors.Is(v.err, ErrPointersNotImplemented) {
			t.Errorf("%s: err = %v, want ErrPointersNotImplemented (log %q)", name, v.err, v.log)
		}
	}
}

func TestFlowLogAttributes(t *testing.T) {
	ok := prog(movImm(0, 0), exit())
	// The success line does not fit a one-byte log.
	req := &Request{Type: linux.BPF_PROG_TYPE_SOCKET_FILTER, Insns: ok, LogLevel: 2, LogSize: 1}
	if _, _, err := Verify(req); err != linuxerr.ENOSPC {
		t.Errorf("err = %v, want ENOSPC", err)
	}
	// With no log, the same program passes.
	req = &Request{Type: linux.BPF_PROG_TYPE_SOCKET_FILTER, Insns: ok}
	res, log, err := Verify(req)
	if err != nil || len(log) != 0 || res.Processed != 2 {
		t.Errorf("no log: %v %q %+v", err, log, res)
	}
}
