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

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/ebpffd"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

// cgroupBPFAttachCheckAncestors checks that the attachment is not blocked by eBPF flags in parent cgroups.
//
// It is analogous to kernel/bpf/cgroup.c:hierarchy_allows_attach() in Linux.
func cgroupBPFAttachCheckAncestors(ancestors []*kernel.Cgroup2BPF, attachType ebpf.CgroupAttachType) error {
	for _, a := range ancestors {
		var flags uint8
		var numProgs int
		if a != nil {
			flags = a.Slots[attachType].Flags
			numProgs = len(a.Slots[attachType].Progs)
		}

		// Parent must either allow multi...
		if (flags & linux.BPF_F_ALLOW_MULTI) == linux.BPF_F_ALLOW_MULTI {
			return nil
		}
		// or, for the first parent we see with a program, it must allow override.
		if numProgs > 0 {
			if (flags & linux.BPF_F_ALLOW_OVERRIDE) == linux.BPF_F_ALLOW_OVERRIDE {
				return nil
			}
			return linuxerr.EPERM
		}
	}

	return nil
}

func bpfProgLoad(t *kernel.Task, attr *linux.BPFAttrProgLoad) (uintptr, error) {
	hasBpf := t.Credentials().HasRootCapability(linux.CAP_BPF)
	hasSysAdmin := t.Credentials().HasRootCapability(linux.CAP_SYS_ADMIN)
	hasNetAdmin := t.Credentials().HasRootCapability(linux.CAP_NET_ADMIN)

	// BPF_PROG_LOAD requires either CAP_BPF or CAP_SYS_ADMIN
	if !hasBpf && !hasSysAdmin {
		return 0, linuxerr.EPERM
	}

	progType := linux.BPFProgramType(attr.ProgType)

	// Extra per-program-type capability checks
	switch progType {
	case linux.BPF_PROG_TYPE_CGROUP_DEVICE:
		if !hasSysAdmin && !hasNetAdmin {
			return 0, linuxerr.EPERM
		}
	default:
		// Unsupported program type
		return 0, linuxerr.EINVAL
	}

	if attr.ProgFlags != 0 {
		// No program flags are supported
		return 0, linuxerr.EINVAL
	}

	if attr.AttachBTFID != 0 || attr.AttachFD != 0 {
		// AttachBTFID and AttachFD are not supported
		return 0, linuxerr.EINVAL
	}

	if attr.InstructionCount == 0 || attr.InstructionCount > linux.BPF_COMPLEXITY_LIMIT_INSNS {
		// Instruction count out of range
		return 0, linuxerr.E2BIG
	}

	// Load the program
	instructionsAddr := hostarch.Addr(attr.Instructions)
	instructions := make([]linux.EBPFInstruction, attr.InstructionCount)
	if _, err := linux.CopyEBPFInstructionSliceIn(t, instructionsAddr, instructions); err != nil {
		return 0, err
	}

	unverifiedProg := ebpf.NewUnverifiedProgram(instructions)

	// Programs are objects with or without --ebpf: an ID, a name and a
	// reference count (bpf_prog_alloc_id, bpf_obj_name_cpy in bpf_prog_load,
	// kernel/bpf/syscall.c, Linux 6.x).
	reg := t.Kernel().ProgRegistry()
	name, err := objNameCopy(attr.ProgName[:])
	if err != nil {
		return 0, err
	}
	license, err := t.CopyInString(hostarch.Addr(attr.License), 127)
	if err != nil {
		return 0, err
	}
	rawID, err := reg.AllocProgID()
	if err != nil {
		return 0, err
	}
	id := ebpf.BPFID(rawID)
	prog, err := unverifiedProg.Validate(id, progType)
	if err != nil {
		reg.FreeProgID(rawID)
		return 0, err
	}
	creds := t.Credentials()
	uid := creds.UserNamespace.MapFromKUID(creds.RealKUID).OrOverflow()
	prog.Own(reg, name, t.Kernel().MonotonicClock().Now().Nanoseconds(), uint32(uid), licenseIsGPLCompatible(license))
	prog.Publish()
	// The fd takes its own reference; drop the creator's.
	defer prog.DecRef()

	// Make a file descriptor referring to the newly-loaded program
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

func bpfProgQuery(t *kernel.Task, attr *linux.BPFAttrProgQuery, attrAddr hostarch.Addr, size int) (uintptr, error) {
	// BPF_PROG_QUERY requires either CAP_NET_ADMIN or CAP_SYS_ADMIN
	if !t.Credentials().HasRootCapability(linux.CAP_NET_ADMIN) && !t.Credentials().HasRootCapability(linux.CAP_SYS_ADMIN) {
		return 0, linuxerr.EPERM
	}

	if attr.QueryFlags&^linux.BPF_F_QUERY_EFFECTIVE != 0 {
		return 0, linuxerr.EINVAL
	}
	effective := attr.QueryFlags&linux.BPF_F_QUERY_EFFECTIVE != 0

	if attr.ProgAttachFlags != 0 {
		// We currently support no prog attach flags.
		return 0, linuxerr.EINVAL
	}

	attachType := ebpf.ParseAttachmentType(linux.BPFAttachType(attr.AttachType))
	if attachType == nil {
		// Invalid attach type
		return 0, linuxerr.EINVAL
	}

	switch attachType := attachType.(type) {
	case ebpf.CgroupAttachType:
		// cgroup v2 eBPF program: first, fetch the cgroup
		cgroup, err := t.GetCgroup2NodeFromFD(uint64(attr.Target))
		if err != nil {
			return 0, err
		}

		count := attr.Count

		// then, access the filters
		var accessErr error
		var outProgs []*ebpf.Program
		var flags uint32
		var revision uint64
		var progCount uint32
		clamp := func() {
			if count > progCount {
				// User requested too many programs: clamp
				count = progCount
			} else if count < progCount && (count != 0 && attr.ProgIDs != 0) {
				// User requested too few programs: indicate that there were more
				// (but we will still copy out what we can)
				accessErr = linuxerr.ENOSPC
			}
		}
		if effective {
			// BPF_F_QUERY_EFFECTIVE: what runs for this cgroup, inherited
			// programs included; attach_flags and revision read as 0.
			if l := cgroup.AcquireEffectiveBPF(attachType); l != nil {
				progs := l.Progs()
				progCount = uint32(len(progs))
				clamp()
				outProgs = append(outProgs, progs[:count]...)
				l.Release()
			}
			attr.Revision = 0
		} else {
			cgroup.IfBPF(func(bpf *kernel.Cgroup2BPF) {
				slot := &bpf.Slots[attachType]
				flags = uint32(slot.Flags)
				revision = slot.Revision
				progCount = uint32(len(slot.Progs))
				clamp()
				for _, p := range slot.Progs[:count] {
					outProgs = append(outProgs, p.Prog)
				}
			})
			attr.Revision = revision + 1
		}

		// Update the attach flags, count, and revision for userspace
		attr.AttachFlags = flags
		attr.Count = progCount
		if _, err := attr.CopyOutN(t, attrAddr, int(size)); err != nil {
			return 0, err
		}

		if attr.ProgIDs != 0 {
			// If requested, copy out the program IDs
			progIDsAddr := hostarch.Addr(attr.ProgIDs)
			for i, prog := range outProgs {
				if _, err := primitive.CopyUint32Out(t, progIDsAddr+hostarch.Addr(i*4), uint32(prog.ID())); err != nil {
					return 0, err
				}
			}
		}

		return 0, accessErr
	default:
		// Unsupported attach type
		return 0, linuxerr.EINVAL
	}
}

func bpfProgAttach(t *kernel.Task, attr *linux.BPFAttrProgAttach) (uintptr, error) {
	// Note the lack of a capability check. A caller needs privilege to open a
	// BPF program fd, but attaching one does not require privilege.

	flags := attr.AttachFlags
	slotFlags := uint8(flags & (linux.BPF_F_ALLOW_OVERRIDE | linux.BPF_F_ALLOW_MULTI))

	attachType := ebpf.ParseAttachmentType(linux.BPFAttachType(attr.AttachType))
	if attachType == nil {
		// Invalid attach type
		return 0, linuxerr.EINVAL
	}

	if attr.ExpectedRevision != 0 {
		// ExpectedRevision currently unsupported
		return 0, linuxerr.EINVAL
	}

	if attr.Relative != 0 {
		// relative_fd and relative_id are currently unsupported
		return 0, linuxerr.EINVAL
	}

	// Per-attachment type attach flags validation
	switch attachType.(type) {
	case ebpf.CgroupAttachType:
		if flags&^(linux.BPF_F_ALLOW_MULTI|linux.BPF_F_ALLOW_OVERRIDE|linux.BPF_F_REPLACE) != 0 {
			// Only BPF_F_ALLOW_MULTI, BPF_F_ALLOW_OVERRIDE and BPF_F_REPLACE
			// are supported.
			return 0, linuxerr.EINVAL
		}
		if flags&linux.BPF_F_ALLOW_MULTI != 0 && flags&linux.BPF_F_ALLOW_OVERRIDE != 0 {
			// BPF_F_ALLW_MULTI and BPF_F_ALLOW_OVERRIDE are mutually exclusive.
			return 0, linuxerr.EINVAL
		}
		if flags&linux.BPF_F_REPLACE != 0 && flags&linux.BPF_F_ALLOW_MULTI == 0 {
			// __cgroup_bpf_attach: a replace needs a multi slot.
			return 0, linuxerr.EINVAL
		}
	default:
		// Unsupported attach type
		return 0, linuxerr.EINVAL
	}

	// Fetch the eBPF program from the specified file descriptor
	ebpfFile := t.GetFile(int32(attr.AttachBPFFD))
	if ebpfFile == nil {
		return 0, linuxerr.EBADF
	}
	defer ebpfFile.DecRef(t)
	ebpfFD, ok := ebpfFile.Impl().(*ebpffd.ProgramFD)
	if !ok {
		// Not an eBPF program fd
		return 0, linuxerr.EINVAL
	}
	prog := ebpfFD.Program()

	matchingProgType := attachType.MatchingProgType()
	if prog.ProgType() != matchingProgType {
		// Program type not valid for this attachment type
		return 0, linuxerr.EINVAL
	}

	if prog.Code() != nil && !progAttachTypeAllowed(t, prog, attr.AttachType) {
		// bpf_prog_attach_check_attach_type: EINVAL whatever the reason.
		return 0, linuxerr.EINVAL
	}

	// BPF_F_REPLACE: the attached program to replace (bpf_prog_get_type of
	// replace_bpf_fd in cgroup_bpf_prog_attach, Linux 6.x).
	var replaceProg *ebpf.Program
	if flags&linux.BPF_F_REPLACE != 0 {
		rf := t.GetFile(int32(attr.ReplaceBPFFD))
		if rf == nil {
			return 0, linuxerr.EBADF
		}
		rfd, ok := rf.Impl().(*ebpffd.ProgramFD)
		if ok {
			replaceProg = rfd.Program()
		}
		rf.DecRef(t)
		if !ok || replaceProg.ProgType() != matchingProgType {
			return 0, linuxerr.EINVAL
		}
	}

	switch attachType := attachType.(type) {
	case ebpf.CgroupAttachType:
		// cgroup v2 eBPF program: first, fetch the referenced cgroup
		cgroup, err := t.GetCgroup2NodeFromFD(uint64(attr.Target))
		if err != nil {
			return 0, err
		}

		// Take the cgroup tree lock
		var attachDelta int32
		err = cgroup.WriteBPF(func(bpf *kernel.Cgroup2BPF, ancestors []*kernel.Cgroup2BPF) error {
			// check if the cgroup's parent(s) allow the attach
			if err := cgroupBPFAttachCheckAncestors(ancestors, attachType); err != nil {
				return err
			}

			slot := &bpf.Slots[attachType]

			if len(slot.Progs) > 0 && slot.Flags != slotFlags {
				// Slot-level flags don't match what userspace requested
				return linuxerr.EPERM
			}

			single := flags&linux.BPF_F_ALLOW_MULTI == 0
			if !single && len(slot.Progs) >= linux.BPF_CGROUP_MAX_PROGS {
				// Slot is already full
				return linuxerr.E2BIG
			}

			// Disallow attaching the same program twice at the same
			// attachment slot with BPF_F_ALLOW_MULTI (find_attach_entry),
			// except as the replacement of itself. Without it the attach
			// replaces the attached program, even by itself.
			replaceIdx := -1
			if !single {
				for i, existingProg := range slot.Progs {
					if replaceProg != nil && existingProg.Prog == replaceProg {
						replaceIdx = i
					}
					if prog == existingProg.Prog && prog != replaceProg {
						return linuxerr.EINVAL
					}
				}
				if replaceProg != nil && replaceIdx < 0 {
					return linuxerr.ENOENT
				}
			}

			// Now, we can do the attachment. The cgroup holds the program
			// until it is detached or the cgroup is removed. A replaced
			// program is released (runs in progress hold the effective list
			// it is still in).
			newProg := &kernel.Cgroup2BPFProgram{
				Prog:  prog,
				Flags: flags &^ linux.BPF_F_REPLACE,
			}
			prog.IncRef()
			countAttach := t.Kernel().EBPF() != nil
			switch {
			case single:
				for _, o := range slot.Progs {
					o.Prog.DecRef()
				}
				if countAttach {
					attachDelta = 1 - int32(len(slot.Progs))
				}
				slot.Progs = []*kernel.Cgroup2BPFProgram{newProg}
			case replaceProg != nil:
				// In place: the position and the count stay. A new slice, as
				// the effective lists read the old one.
				progs := append([]*kernel.Cgroup2BPFProgram(nil), slot.Progs...)
				progs[replaceIdx].Prog.DecRef()
				progs[replaceIdx] = newProg
				slot.Progs = progs
			default:
				slot.Progs = append(slot.Progs, newProg)
				if countAttach {
					attachDelta = 1
				}
			}
			slot.Flags = slotFlags
			slot.Revision++

			return nil
		})
		if attachDelta != 0 {
			t.Kernel().EBPF().AttachChange(attachType, attachDelta)
		}
		return 0, err

	default:
		// Unsupported attachment type
		return 0, linuxerr.EINVAL

	}
}

// bpfProgDetach is BPF_PROG_DETACH of a cgroup attach type
// (bpf_prog_detach, cgroup_bpf_prog_detach, __cgroup_bpf_detach in Linux
// a79543c1). Deviation: expected_revision must be 0 (as for attach).
func bpfProgDetach(t *kernel.Task, attr *linux.BPFAttrProgAttach) (uintptr, error) {
	attachType := ebpf.ParseAttachmentType(linux.BPFAttachType(attr.AttachType))
	cgroupType, ok := attachType.(ebpf.CgroupAttachType)
	if !ok {
		// attach_type_to_prog_type gives UNSPEC: EINVAL whatever else is set.
		return 0, linuxerr.EINVAL
	}
	if attr.AttachFlags != 0 || attr.Relative != 0 || attr.ExpectedRevision != 0 {
		return 0, linuxerr.EINVAL
	}
	cgroup, err := t.GetCgroup2NodeFromFD(uint64(attr.Target))
	if err != nil {
		return 0, err
	}

	// A program fd of the wrong type or none is not an error: it is detached
	// by position, if the caller may.
	var prog *ebpf.Program
	if f := t.GetFile(int32(attr.AttachBPFFD)); f != nil {
		if pfd, ok := f.Impl().(*ebpffd.ProgramFD); ok && pfd.Program().ProgType() == attachType.MatchingProgType() {
			prog = pfd.Program()
		}
		f.DecRef(t)
	}
	netCapable := t.Credentials().HasRootCapability(linux.CAP_NET_ADMIN) || t.Credentials().HasRootCapability(linux.CAP_SYS_ADMIN)

	var removed *ebpf.Program
	err = cgroup.WriteBPF(func(bpf *kernel.Cgroup2BPF, _ []*kernel.Cgroup2BPF) error {
		var err error
		removed, err = bpf.Detach(cgroupType, prog, netCapable)
		return err
	})
	if err != nil {
		return 0, err
	}
	// The reference the cgroup held.
	removed.DecRef()
	if reg := t.Kernel().EBPF(); reg != nil {
		reg.AttachChange(cgroupType, -1)
	}
	return 0, nil
}

// Bpf implements Linux syscall bpf(2).
func Bpf(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	cmd := args[0].Int()
	attrAddr := args[1].Pointer()
	size := args[2].Uint()

	if reg := t.Kernel().EBPF(); reg != nil {
		// bpf_check_uarg_tail_zero comes first, for every command.
		if _, err := bpfObjectsAttr(t, attrAddr, size); err != nil {
			return 0, nil, err
		}
		if ret, handled, err := bpfObjects(t, reg, cmd, attrAddr, size); handled {
			return ret, nil, err
		}
	} else if cmd == linux.BPF_PROG_GET_FD_BY_ID || cmd == linux.BPF_OBJ_GET_INFO_BY_FD {
		// The commands on program objects work without --ebpf too (maps,
		// and so the other object commands, do not exist then).
		attr, err := bpfObjectsAttr(t, attrAddr, size)
		if err != nil {
			return 0, nil, err
		}
		if cmd == linux.BPF_OBJ_GET_INFO_BY_FD {
			return 0, nil, bpfObjGetInfo(t, attr, attrAddr)
		}
		ret, err := bpfProgGetFDByID(t, t.Kernel().ProgRegistry(), attr)
		return ret, nil, err
	}

	// Copy in BPF attr struct from userspace
	attr, err := copyInBPFAttr(t, cmd, attrAddr, int(size))
	if err != nil {
		return 0, nil, err
	}

	switch attr := attr.(type) {
	case *linux.BPFAttrProgLoad:
		fd, err := bpfProgLoad(t, attr)
		return fd, nil, err

	case *linux.BPFAttrProgQuery:
		size := min(int(size), attr.SizeBytes())
		ret, err := bpfProgQuery(t, attr, attrAddr, size)
		return ret, nil, err

	case *linux.BPFAttrProgAttach:
		if cmd == linux.BPF_PROG_DETACH {
			ret, err := bpfProgDetach(t, attr)
			return ret, nil, err
		}
		ret, err := bpfProgAttach(t, attr)
		return ret, nil, err

	default:
		// Unsupported command.
		if t.Kernel().EBPF() != nil && (cmd < 0 || cmd > linux.BPF_PROG_ASSOC_STRUCT_OPS) {
			return 0, nil, linuxerr.EINVAL
		}
		if !t.HasRootCapability(linux.CAP_SYS_ADMIN) {
			return 0, nil, linuxerr.EPERM
		}
		return 0, nil, linuxerr.EINVAL
	}
}

// copyInBPFAttr fetches and returns a BPFAttr of the type specified by cmd from userspace.
//
// If cmd is invalid or unsupported, the nil BPFAttr is returned (along with no error).
func copyInBPFAttr(t *kernel.Task, cmd int32, addr hostarch.Addr, size int) (linux.BPFAttr, error) {
	// Invalid size. Negative size here would indicate overflow
	if size < 0 || size > int(hostarch.PageSize) {
		return nil, linuxerr.E2BIG
	}

	var bpfAttr linux.BPFAttr
	switch cmd {
	case linux.BPF_PROG_LOAD:
		bpfAttr = &linux.BPFAttrProgLoad{}
	case linux.BPF_PROG_QUERY:
		bpfAttr = &linux.BPFAttrProgQuery{}
	case linux.BPF_PROG_ATTACH, linux.BPF_PROG_DETACH:
		bpfAttr = &linux.BPFAttrProgAttach{}
	default:
		return nil, nil
	}

	// Copy in the valid fields of the BPFAttr structure
	copySize := min(int(size), bpfAttr.SizeBytes())
	if _, err := bpfAttr.CopyInN(t, addr, copySize); err != nil {
		return nil, err
	}

	if size > linux.BPF_ATTR_SIZE {
		// Userspace has a newer union version. Check that the fields we don't
		// know about are zeroed out.
		buf := make([]byte, size-linux.BPF_ATTR_SIZE)
		if _, err := t.CopyInBytes(addr+hostarch.Addr(linux.BPF_ATTR_SIZE), buf); err != nil {
			return nil, err
		}

		for _, b := range buf {
			if b != 0 {
				return nil, linuxerr.E2BIG
			}
		}
	}

	if size > bpfAttr.SizeBytes() {
		// Check that the fields after this union *variant* (but still within
		// the overall union) are zeroed out.
		buf := make([]byte, min(size, linux.BPF_ATTR_SIZE)-bpfAttr.SizeBytes())
		if _, err := t.CopyInBytes(addr+hostarch.Addr(bpfAttr.SizeBytes()), buf); err != nil {
			return nil, err
		}

		for _, b := range buf {
			if b != 0 {
				return nil, linuxerr.EINVAL
			}
		}
	}

	return bpfAttr, nil
}
