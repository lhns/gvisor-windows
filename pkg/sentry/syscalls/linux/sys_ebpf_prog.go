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

package linux

// BPF_PROG_LOAD through the verifier (ADR 0079), used with --ebpf. Follows
// bpf_prog_load, bpf_prog_alloc_attr, bpf_prog_load_check_attach,
// bpf_prog_load_fixup_attach_type, is_net_admin_prog_type,
// is_perfmon_prog_type and bpf_prog_attach_check_attach_type in
// kernel/bpf/syscall.c, bpf_check's log handling in kernel/bpf/verifier.c,
// bpf_vlog_finalize in kernel/bpf/log.c and bpf_prog_dev_bound_init in
// kernel/bpf/offload.c, at Linux a79543c1.
//
// Accepted deviations from Linux:
//   - Unprivileged loads are EPERM whatever the sysctl says (owner decision).
//   - BTF objects cannot exist, so func_info/line_info are EBADF or EINVAL,
//     as for a fd that is not a BTF fd; CO-RE relocations, fd_array,
//     signatures, entries and BPF tokens are EINVAL.
//   - A load for a network device (prog_ifindex) is EINVAL: no device
//     offloads.
//   - enforce_expected_attach_type of CGROUP_SKB programs is not tracked: a
//     CGROUP_SKB program can attach in either direction.

import (
	stderrors "errors"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/ebpf/verifier"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/ebpffd"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

const (
	// The attr ends at keyring_id, the last field linux.BPFAttrProgLoad has
	// (Linux 7.0's last field too); newer fields (entries) are bytes after
	// the union and E2BIG.
	attrProgLoadEnd = 168
	// offsetofend(union bpf_attr, log_true_size), and the field's offset.
	attrLogTrueSizeEnd = 144
	attrLogTrueSizeOff = 140

	progFlagStrictAlignment  = 1 << 0
	progFlagAnyAlignment     = 1 << 1
	progFlagTestRND          = 1 << 2
	progFlagTestStateFreq    = 1 << 3
	progFlagSleepable        = 1 << 4
	progFlagXDPHasFrags      = 1 << 5
	progFlagXDPDevBoundOnly  = 1 << 6
	progFlagTestRegInvariant = 1 << 7
	progFlagTokenFD          = 1 << 16
	progFlagsKnown           = progFlagStrictAlignment | progFlagAnyAlignment | progFlagTestRND |
		progFlagTestStateFreq | progFlagSleepable | progFlagXDPHasFrags | progFlagXDPDevBoundOnly |
		progFlagTestRegInvariant | progFlagTokenFD

	// BPF_LOG_* of include/linux/bpf_verifier.h.
	logMask  = 1 | 2 | 4 | 8
	logFixed = 8
	// maxLogSize is UINT_MAX >> 2.
	maxLogSize = 0xffffffff >> 2
)

// progTypeVerified reports whether PROG_LOAD of the type goes through the
// verifier. Everything else keeps its earlier behaviour (CGROUP_DEVICE is
// stored and never run; other types are unsupported).
func progTypeVerified(typ linux.BPFProgramType) bool {
	switch typ {
	case linux.BPF_PROG_TYPE_SOCKET_FILTER, linux.BPF_PROG_TYPE_KPROBE, linux.BPF_PROG_TYPE_SCHED_CLS,
		linux.BPF_PROG_TYPE_SCHED_ACT, linux.BPF_PROG_TYPE_TRACEPOINT, linux.BPF_PROG_TYPE_XDP,
		linux.BPF_PROG_TYPE_CGROUP_SKB, linux.BPF_PROG_TYPE_CGROUP_SOCK, linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
		linux.BPF_PROG_TYPE_CGROUP_SOCKOPT:
		return true
	}
	return false
}

// progNeedsNetAdmin is is_net_admin_prog_type, for the verified types.
func progNeedsNetAdmin(typ linux.BPFProgramType) bool {
	switch typ {
	case linux.BPF_PROG_TYPE_SCHED_CLS, linux.BPF_PROG_TYPE_SCHED_ACT, linux.BPF_PROG_TYPE_XDP,
		linux.BPF_PROG_TYPE_CGROUP_SOCK, linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_PROG_TYPE_CGROUP_SOCKOPT:
		return true
	}
	return false
}

// progNeedsPerfmon is is_perfmon_prog_type, for the verified types.
func progNeedsPerfmon(typ linux.BPFProgramType) bool {
	return typ == linux.BPF_PROG_TYPE_KPROBE || typ == linux.BPF_PROG_TYPE_TRACEPOINT
}

// progLoadCheckAttach is bpf_prog_load_check_attach for the verified types
// (no BTF ids can reach it).
func progLoadCheckAttach(typ linux.BPFProgramType, expected linux.BPFAttachType) error {
	ok := true
	switch typ {
	case linux.BPF_PROG_TYPE_CGROUP_SOCK:
		switch expected {
		case linux.BPF_CGROUP_INET_SOCK_CREATE, linux.BPF_CGROUP_INET_SOCK_RELEASE,
			linux.BPF_CGROUP_INET4_POST_BIND, linux.BPF_CGROUP_INET6_POST_BIND:
		default:
			ok = false
		}
	case linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR:
		switch expected {
		case linux.BPF_CGROUP_INET4_BIND, linux.BPF_CGROUP_INET6_BIND, linux.BPF_CGROUP_INET4_CONNECT,
			linux.BPF_CGROUP_INET6_CONNECT, linux.BPF_CGROUP_UNIX_CONNECT, linux.BPF_CGROUP_INET4_GETPEERNAME,
			linux.BPF_CGROUP_INET6_GETPEERNAME, linux.BPF_CGROUP_UNIX_GETPEERNAME, linux.BPF_CGROUP_INET4_GETSOCKNAME,
			linux.BPF_CGROUP_INET6_GETSOCKNAME, linux.BPF_CGROUP_UNIX_GETSOCKNAME, linux.BPF_CGROUP_UDP4_SENDMSG,
			linux.BPF_CGROUP_UDP6_SENDMSG, linux.BPF_CGROUP_UNIX_SENDMSG, linux.BPF_CGROUP_UDP4_RECVMSG,
			linux.BPF_CGROUP_UDP6_RECVMSG, linux.BPF_CGROUP_UNIX_RECVMSG:
		default:
			ok = false
		}
	case linux.BPF_PROG_TYPE_CGROUP_SKB:
		ok = expected == linux.BPF_CGROUP_INET_INGRESS || expected == linux.BPF_CGROUP_INET_EGRESS
	case linux.BPF_PROG_TYPE_CGROUP_SOCKOPT:
		ok = expected == linux.BPF_CGROUP_SETSOCKOPT || expected == linux.BPF_CGROUP_GETSOCKOPT
	}
	if !ok {
		return linuxerr.EINVAL
	}
	return nil
}

// progAttachTypeAllowed is bpf_prog_attach_check_attach_type for programs
// that were verified (the caller turns every failure into EINVAL, as
// bpf_prog_attach does).
func progAttachTypeAllowed(t *kernel.Task, prog *ebpf.Program, attachType uint32) bool {
	switch prog.ProgType() {
	case linux.BPF_PROG_TYPE_CGROUP_SOCK, linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_PROG_TYPE_CGROUP_SOCKOPT:
		return attachType == uint32(prog.ExpectedAttach())
	case linux.BPF_PROG_TYPE_CGROUP_SKB:
		// Loadable unprivileged elsewhere; the permission is checked here.
		return bpfCapable(t, linux.CAP_NET_ADMIN)
	}
	return true
}

// logAttrValid is bpf_verifier_log_attr_valid.
func logAttrValid(level uint32, buf uint64, size uint32) bool {
	if (buf != 0) != (size != 0) {
		return false
	}
	if buf != 0 && level == 0 {
		return false
	}
	return level&^logMask == 0 && size <= maxLogSize
}

// bpfProgLoadVerified is BPF_PROG_LOAD for the verified types
// (bpf_prog_load). attr is the zero-padded union; size is what the caller
// passed (log_true_size is written only if it covers the field).
func bpfProgLoadVerified(t *kernel.Task, reg *ebpf.Registry, attr []byte, attrAddr hostarch.Addr, size uint32) (uintptr, error) {
	if err := checkAttr(attr, attrProgLoadEnd); err != nil {
		return 0, err
	}
	typ := linux.BPFProgramType(le.Uint32(attr[0:]))
	insnCnt := le.Uint32(attr[4:])
	insnsAddr := hostarch.Addr(le.Uint64(attr[8:]))
	licenseAddr := hostarch.Addr(le.Uint64(attr[16:]))
	logLevel := le.Uint32(attr[24:])
	logSize := le.Uint32(attr[28:])
	logBuf := hostarch.Addr(le.Uint64(attr[32:]))
	progFlags := le.Uint32(attr[44:])
	ifindex := le.Uint32(attr[64:])
	expected := linux.BPFAttachType(le.Uint32(attr[68:]))
	funcInfoCnt := le.Uint32(attr[88:])
	lineInfoCnt := le.Uint32(attr[104:])
	attachBTFID := le.Uint32(attr[108:])
	attachProgFD := le.Uint32(attr[112:])
	coreReloCnt := le.Uint32(attr[116:])
	fdArray := le.Uint64(attr[120:])
	tokenFD := int32(le.Uint32(attr[144:]))
	fdArrayCnt := le.Uint32(attr[148:])
	signature := le.Uint64(attr[152:])
	progBTFFD := int32(le.Uint32(attr[72:]))

	// bpf_prog_alloc_attr.
	if progFlags&^progFlagsKnown != 0 {
		return 0, linuxerr.EINVAL
	}
	if typ == linux.BPF_PROG_TYPE_CGROUP_SOCK && expected == 0 {
		expected = linux.BPF_CGROUP_INET_SOCK_CREATE
	}
	if progFlags&progFlagTokenFD != 0 {
		// No fd is a BPF token.
		file := t.GetFile(tokenFD)
		if file == nil {
			return 0, linuxerr.EBADF
		}
		file.DecRef(t)
		return 0, linuxerr.EINVAL
	}
	// Owner decision: no unprivileged loads, whatever the sysctl says.
	if !bpfCapable(t, linux.CAP_BPF) {
		return 0, linuxerr.EPERM
	}
	if insnCnt == 0 || insnCnt > linux.BPF_COMPLEXITY_LIMIT_INSNS {
		return 0, linuxerr.E2BIG
	}
	if progNeedsNetAdmin(typ) && !bpfCapable(t, linux.CAP_NET_ADMIN) {
		return 0, linuxerr.EPERM
	}
	if progNeedsPerfmon(typ) && !bpfCapable(t, linux.CAP_PERFMON) {
		return 0, linuxerr.EPERM
	}
	// attach_prog_fd names a program or a BTF object, attach_btf_id a type
	// of the kernel's BTF; neither exists here, and no verified type takes
	// one.
	if attachProgFD != 0 || attachBTFID != 0 {
		return 0, linuxerr.EINVAL
	}
	if err := progLoadCheckAttach(typ, expected); err != nil {
		return 0, err
	}
	insns := make([]linux.EBPFInstruction, insnCnt)
	if _, err := linux.CopyEBPFInstructionSliceIn(t, insnsAddr, insns); err != nil {
		return 0, linuxerr.EFAULT
	}
	// strncpy_from_bpfptr(license, 127): a longer string is cut, and no cut
	// string is GPL compatible.
	license, err := t.CopyInString(licenseAddr, 127)
	if err != nil && !linuxerr.Equals(linuxerr.ENAMETOOLONG, err) {
		return 0, linuxerr.EFAULT
	}
	gpl := err == nil && licenseIsGPLCompatible(license)
	if ifindex != 0 {
		// bpf_prog_dev_bound_init: only XDP and SCHED_CLS programs can bind
		// to a device, and the sandbox has no device that offloads.
		return 0, linuxerr.EINVAL
	}
	name, err := objNameCopy(attr[48:64])
	if err != nil {
		return 0, err
	}
	// can_be_sleepable: of the verified types only KPROBE (uprobes) and
	// TRACEPOINT.
	if progFlags&progFlagSleepable != 0 && !progNeedsPerfmon(typ) {
		return 0, linuxerr.EINVAL
	}

	// bpf_check: the log attributes first.
	if !logAttrValid(logLevel, uint64(logBuf), logSize) {
		return 0, linuxerr.EINVAL
	}
	if fdArrayCnt != 0 || fdArray != 0 || signature != 0 || coreReloCnt != 0 {
		return 0, linuxerr.EINVAL
	}
	// finish is bpf_vlog_finalize and the log_true_size write that follow the
	// main pass of bpf_check; ret is the result so far. The verifier's log is
	// the whole log: it is cut to the user's size here, which also gives
	// log_true_size when the log did not fit.
	logged := logLevel != 0
	finish := func(log []byte, ret error) error {
		var trueSize uint32
		if logged {
			// len_max counts the log also without a buffer.
			trueSize = uint32(len(log) + 1)
		}
		if logBuf != 0 {
			room := int(logSize) - 1
			out := log
			if len(log) > room {
				if logLevel&logFixed != 0 {
					out = log[:room]
				} else {
					out = log[len(log)-room:]
				}
				ret = linuxerr.ENOSPC
			}
			buf := make([]byte, len(out)+1)
			copy(buf, out)
			if _, err := t.CopyOutBytes(logBuf, buf); err != nil {
				ret = linuxerr.EFAULT
			}
		}
		if size >= attrLogTrueSizeEnd {
			var b [4]byte
			le.PutUint32(b[:], trueSize)
			if _, err := t.CopyOutBytes(attrAddr+attrLogTrueSizeOff, b[:]); err != nil {
				ret = linuxerr.EFAULT
			}
		}
		return ret
	}

	// check_btf_info_early: with func_info or line_info, prog_btf_fd must be
	// a BTF fd, and none exists.
	if funcInfoCnt != 0 || lineInfoCnt != 0 {
		file := t.GetFile(progBTFFD)
		if file == nil {
			return 0, finish(nil, linuxerr.EBADF)
		}
		file.DecRef(t)
		return 0, finish(nil, linuxerr.EINVAL)
	}

	var mapRefs []*ebpffd.Map
	releaseMaps := func() {
		for _, m := range mapRefs {
			m.DecRef(context.Background())
		}
	}
	req := &verifier.Request{
		Type:           typ,
		ExpectedAttach: expected,
		Insns:          insns,
		GPL:            gpl,
		ProgFlags:      progFlags,
		NCPU:           int(t.Kernel().ApplicationCores()),
		// One reference per call, owned by the program or dropped below.
		MapByFD: func(fd int32) (maps.Map, error) {
			file, mfd, err := mapFromFD(t, fd)
			if err != nil {
				return nil, err
			}
			defer file.DecRef(t)
			obj := mfd.Map()
			obj.IncRef()
			mapRefs = append(mapRefs, obj)
			return obj.Impl(), nil
		},
	}
	if logged {
		req.LogLevel = logLevel
		req.LogSize = maxLogSize // cut by finish
	}
	res, log, verr := verifyGuarded(req)
	if err := finish(log, verr); err != nil {
		releaseMaps()
		return 0, err
	}

	rawID, err := reg.AllocProgID()
	if err != nil {
		releaseMaps()
		return 0, err
	}
	up := ebpf.NewUnverifiedProgram(insns)
	prog, _ := up.Validate(ebpf.BPFID(rawID), typ)
	creds := t.Credentials()
	uid := creds.UserNamespace.MapFromKUID(creds.RealKUID).OrOverflow()
	prog.Own(reg, name, t.Kernel().MonotonicClock().Now().Nanoseconds(), uint32(uid), gpl)
	var mapIDs []uint32
	seen := make(map[*ebpffd.Map]bool, len(mapRefs))
	for _, m := range mapRefs {
		if !seen[m] {
			seen[m] = true
			mapIDs = append(mapIDs, m.ID())
		}
	}
	prog.SetVerified(res.Code, res.Processed, mapIDs, expected, releaseMaps)
	prog.Publish()
	// The fd takes its own reference; drop the creator's (the last one
	// releases the maps and the ID if the fd cannot be made).
	defer prog.DecRef()

	file, err := ebpffd.New(t, t.Kernel().VFS(), uint32(linux.O_RDWR), prog)
	if err != nil {
		return 0, err
	}
	defer file.DecRef(t)
	fd, err := t.NewFDFrom(0, file, kernel.FDFlags{CloseOnExec: true})
	if err != nil {
		return 0, err
	}
	return uintptr(fd), nil
}

// verifyGuarded runs the verifier so that a verifier bug cannot take the
// Sentry down: a panic, or an error that is not an errno, rejects the program
// with EINVAL and is logged once.
func verifyGuarded(req *verifier.Request) (res *verifier.Result, vlog []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Warningf("eBPF verifier panic, program rejected: %v", r)
			res, vlog, err = nil, nil, linuxerr.EINVAL
		}
	}()
	res, vlog, err = verifier.Verify(req)
	if err != nil {
		var e *errors.Error
		if !stderrors.As(err, &e) {
			log.Warningf("eBPF verifier returned a non-errno error, program rejected: %v", err)
			err = linuxerr.EINVAL
		}
	}
	return res, vlog, err
}
