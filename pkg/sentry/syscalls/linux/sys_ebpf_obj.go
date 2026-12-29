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

// The bpf(2) commands of eBPF objects (ADR 0079), used with --ebpf. Follows
// kernel/bpf/syscall.c (__sys_bpf, map_create, map_*_elem, bpf_obj_pin,
// bpf_obj_get, bpf_obj_get_info_by_fd) and kernel/bpf/inode.c at Linux
// a79543c1. bpf_attr variants are decoded by hand from their uapi offsets.

import (
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/bpffs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/ebpffd"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// Offsets and sizes in union bpf_attr and the info structs.
const (
	// Command attribute layouts: the end of the last field of each, which
	// CHECK_ATTR uses.
	attrMapCreateEnd = 80 // BPF_MAP_CREATE_LAST_FIELD map_token_fd (excl_prog_hash is not supported)
	attrElemEnd      = 32 // BPF_MAP_LOOKUP_ELEM, BPF_MAP_UPDATE_ELEM: flags
	attrDeleteEnd    = 16 // BPF_MAP_DELETE_ELEM: key
	attrNextKeyEnd   = 24 // BPF_MAP_GET_NEXT_KEY: next_key
	attrObjEnd       = 20 // BPF_OBJ: path_fd
	attrInfoEnd      = 16 // BPF_OBJ_GET_INFO_BY_FD: info

	progInfoSize   = 232 // struct bpf_prog_info
	progInfoExpect = 232 // offsetofend(owner_prog_id)
	mapInfoSize    = 104 // struct bpf_map_info
	mapInfoExpect  = 100 // offsetofend(hash_size)
)

var le = hostarch.ByteOrder

// bpfCapable is bpf_token_capable(NULL, cap): capable() in the sandbox's root
// user namespace, where CAP_SYS_ADMIN stands for the narrower capabilities.
func bpfCapable(t *kernel.Task, cp linux.Capability) bool {
	return t.HasRootCapability(cp) || (cp != linux.CAP_SYS_ADMIN && t.HasRootCapability(linux.CAP_SYS_ADMIN))
}

// bpfObjectsAttr copies in the attr of a command as __sys_bpf does:
// bpf_check_uarg_tail_zero against the union (E2BIG), then the first
// min(size, sizeof) bytes, zero-padded to the union.
func bpfObjectsAttr(t *kernel.Task, addr hostarch.Addr, size uint32) ([]byte, error) {
	if size > uint32(hostarch.PageSize) {
		return nil, linuxerr.E2BIG
	}
	union := uint32(linux.BPF_ATTR_SIZE)
	if size > union {
		tail := make([]byte, size-union)
		if _, err := t.CopyInBytes(addr+hostarch.Addr(union), tail); err != nil {
			return nil, err
		}
		for _, b := range tail {
			if b != 0 {
				return nil, linuxerr.E2BIG
			}
		}
		size = union
	}
	attr := make([]byte, union)
	if size > 0 {
		if _, err := t.CopyInBytes(addr, attr[:size]); err != nil {
			return nil, err
		}
	}
	return attr, nil
}

// checkAttr is CHECK_ATTR: EINVAL if a byte after the last field of the
// command is not zero.
func checkAttr(attr []byte, end int) error {
	for _, b := range attr[end:] {
		if b != 0 {
			return linuxerr.EINVAL
		}
	}
	return nil
}

// bpfObjects runs the object commands. handled is false for a command that
// is not one of them.
func bpfObjects(t *kernel.Task, reg *ebpf.Registry, cmd int32, addr hostarch.Addr, size uint32) (ret uintptr, handled bool, err error) {
	attr, err := bpfObjectsAttr(t, addr, size)
	if err != nil {
		return 0, true, err
	}
	switch cmd {
	case linux.BPF_PROG_LOAD:
		// CGROUP_DEVICE and the types without support take the earlier path.
		if !progTypeVerified(linux.BPFProgramType(le.Uint32(attr[0:]))) {
			return 0, false, nil
		}
		ret, err = bpfProgLoadVerified(t, reg, attr, addr, size)
	case linux.BPF_MAP_CREATE:
		ret, err = bpfMapCreate(t, reg, attr)
	case linux.BPF_MAP_LOOKUP_ELEM:
		err = bpfMapLookup(t, attr)
	case linux.BPF_MAP_UPDATE_ELEM:
		err = bpfMapUpdate(t, attr)
	case linux.BPF_MAP_DELETE_ELEM:
		err = bpfMapDelete(t, attr)
	case linux.BPF_MAP_GET_NEXT_KEY:
		err = bpfMapNextKey(t, attr)
	case linux.BPF_OBJ_PIN:
		err = bpfObjPin(t, attr)
	case linux.BPF_OBJ_GET:
		ret, err = bpfObjGet(t, attr)
	case linux.BPF_OBJ_GET_INFO_BY_FD:
		err = bpfObjGetInfo(t, attr, addr)
	case linux.BPF_PROG_GET_FD_BY_ID:
		ret, err = bpfProgGetFDByID(t, reg, attr)
	default:
		return 0, false, nil
	}
	return ret, true, err
}

// objNameCopy is bpf_obj_name_cpy: isalnum, '_' and '.' only, and a NUL
// within the size.
func objNameCopy(src []byte) ([linux.BPF_OBJ_NAME_LEN]byte, error) {
	var dst [linux.BPF_OBJ_NAME_LEN]byte
	for i, c := range src {
		if c == 0 {
			return dst, nil
		}
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '.') {
			return dst, linuxerr.EINVAL
		}
		dst[i] = c
	}
	return dst, linuxerr.EINVAL
}

// mapFileFlags is bpf_get_file_flag: the access mode of an fd for the flags
// of BPF_F_RDONLY and BPF_F_WRONLY.
func mapFileFlags(flags uint32) (uint32, error) {
	switch {
	case flags&linux.BPF_F_RDONLY != 0 && flags&linux.BPF_F_WRONLY != 0:
		return 0, linuxerr.EINVAL
	case flags&linux.BPF_F_RDONLY != 0:
		return linux.O_RDONLY, nil
	case flags&linux.BPF_F_WRONLY != 0:
		return linux.O_WRONLY, nil
	}
	return linux.O_RDWR, nil
}

// mapTypeCapability returns the capability map_create requires for a map
// type under the sysctl check ("check privileged map type permissions"), the
// zero capability's ok=false for a type that needs none, and known=false for
// a type Linux has no ops for (EINVAL).
func mapTypeCapability(typ linux.BPFMapType) (cp linux.Capability, needed, known bool) {
	switch typ {
	case linux.BPF_MAP_TYPE_ARRAY, linux.BPF_MAP_TYPE_PERCPU_ARRAY, linux.BPF_MAP_TYPE_PROG_ARRAY,
		linux.BPF_MAP_TYPE_PERF_EVENT_ARRAY, linux.BPF_MAP_TYPE_CGROUP_ARRAY, linux.BPF_MAP_TYPE_ARRAY_OF_MAPS,
		linux.BPF_MAP_TYPE_HASH, linux.BPF_MAP_TYPE_RHASH, linux.BPF_MAP_TYPE_PERCPU_HASH,
		linux.BPF_MAP_TYPE_HASH_OF_MAPS, linux.BPF_MAP_TYPE_RINGBUF, linux.BPF_MAP_TYPE_USER_RINGBUF,
		linux.BPF_MAP_TYPE_CGROUP_STORAGE, linux.BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE:
		return 0, false, true
	case linux.BPF_MAP_TYPE_SK_STORAGE, linux.BPF_MAP_TYPE_INODE_STORAGE, linux.BPF_MAP_TYPE_TASK_STORAGE,
		linux.BPF_MAP_TYPE_CGRP_STORAGE, linux.BPF_MAP_TYPE_BLOOM_FILTER, linux.BPF_MAP_TYPE_LPM_TRIE,
		linux.BPF_MAP_TYPE_REUSEPORT_SOCKARRAY, linux.BPF_MAP_TYPE_STACK_TRACE, linux.BPF_MAP_TYPE_QUEUE,
		linux.BPF_MAP_TYPE_STACK, linux.BPF_MAP_TYPE_LRU_HASH, linux.BPF_MAP_TYPE_LRU_PERCPU_HASH,
		linux.BPF_MAP_TYPE_STRUCT_OPS, linux.BPF_MAP_TYPE_CPUMAP, linux.BPF_MAP_TYPE_ARENA,
		linux.BPF_MAP_TYPE_INSN_ARRAY:
		return linux.CAP_BPF, true, true
	case linux.BPF_MAP_TYPE_SOCKMAP, linux.BPF_MAP_TYPE_SOCKHASH, linux.BPF_MAP_TYPE_DEVMAP,
		linux.BPF_MAP_TYPE_DEVMAP_HASH, linux.BPF_MAP_TYPE_XSKMAP:
		return linux.CAP_NET_ADMIN, true, true
	}
	return 0, false, false
}

// bpfMapCreate is BPF_MAP_CREATE (map_create, map_create_alloc). maps.New
// does the type's alloc check and the allocation in one call, so the
// capability checks, which Linux makes between the two, come first: a caller
// without the capability gets EPERM where Linux would report an invalid
// attribute of a map type it may not create.
func bpfMapCreate(t *kernel.Task, reg *ebpf.Registry, attr []byte) (uintptr, error) {
	if err := checkAttr(attr, attrMapCreateEnd); err != nil {
		return 0, err
	}
	var spec maps.Spec
	spec.Type = linux.BPFMapType(le.Uint32(attr[0:]))
	spec.KeySize = le.Uint32(attr[4:])
	spec.ValueSize = le.Uint32(attr[8:])
	spec.MaxEntries = le.Uint32(attr[12:])
	spec.Flags = le.Uint32(attr[16:])
	innerMapFD := le.Uint32(attr[20:])
	spec.NumaNode = le.Uint32(attr[24:])
	copy(spec.Name[:], attr[28:44])
	mapIfindex := le.Uint32(attr[44:])
	btfFD := le.Uint32(attr[48:])
	btfKey := le.Uint32(attr[52:])
	btfValue := le.Uint32(attr[56:])
	btfVmlinux := le.Uint32(attr[60:])
	mapExtra := le.Uint64(attr[64:])
	_ = innerMapFD

	// BTF: no BTF object can exist (BPF_BTF_LOAD is not supported), so the fd
	// is bad or not a BTF fd.
	if btfVmlinux != 0 {
		return 0, linuxerr.EINVAL // only STRUCT_OPS maps take it
	}
	if btfKey != 0 && btfValue == 0 {
		return 0, linuxerr.EINVAL
	}
	if mapExtra != 0 { // only bloom filters and arenas take map_extra
		return 0, linuxerr.EINVAL
	}
	if btfKey != 0 || btfValue != 0 {
		file := t.GetFile(int32(btfFD))
		if file == nil {
			return 0, linuxerr.EBADF
		}
		file.DecRef(t)
		return 0, linuxerr.EINVAL
	}
	if mapIfindex != 0 {
		// Map offload to a device: only with CAP_SYS_ADMIN, and the
		// sandbox has no offload-capable device.
		if !t.HasRootCapability(linux.CAP_SYS_ADMIN) {
			return 0, linuxerr.EPERM
		}
		return 0, linuxerr.EINVAL
	}

	capNeeded, needed, known := mapTypeCapability(spec.Type)
	if !known {
		return 0, linuxerr.EINVAL
	}
	// The sysctl gates the creation for callers without CAP_BPF; "other
	// actions depend on fd availability and access to bpffs".
	if reg.Unpriv.Load() != 0 && !bpfCapable(t, linux.CAP_BPF) {
		return 0, linuxerr.EPERM
	}
	if needed && !bpfCapable(t, capNeeded) {
		return 0, linuxerr.EPERM
	}
	// htab_map_alloc_check: BPF_F_ZERO_SEED needs CAP_SYS_ADMIN.
	if spec.Flags&linux.BPF_F_ZERO_SEED != 0 && !t.HasRootCapability(linux.CAP_SYS_ADMIN) &&
		(spec.Type == linux.BPF_MAP_TYPE_HASH || spec.Type == linux.BPF_MAP_TYPE_PERCPU_HASH) {
		return 0, linuxerr.EPERM
	}
	accMode, err := mapFileFlags(spec.Flags)
	if err != nil {
		return 0, err
	}
	if _, err := objNameCopy(attr[28:44]); err != nil {
		return 0, err
	}

	obj, err := ebpffd.NewMap(spec, ebpffd.MapParams{
		Reg:     reg,
		MF:      t.Kernel().MemoryFile(),
		MemCgID: pgalloc.MemoryCgroupIDFromContext(t),
		NCPU:    int(t.Kernel().ApplicationCores()),
		NetDevExists: func(ifindex int32) bool {
			stack := t.NetworkNamespace().Stack()
			if stack == nil {
				return false
			}
			_, ok := stack.Interfaces()[ifindex]
			return ok
		},
	})
	if err != nil {
		return 0, err
	}
	defer obj.DecRef(t) // the fd holds its own reference
	file, err := ebpffd.NewMapFD(t, t.Kernel().VFS(), accMode, obj)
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

// mapFromFD returns the map fd of fd (__bpf_map_get): EBADF if there is no
// such fd, EINVAL if it is not a map. The caller drops the file.
func mapFromFD(t *kernel.Task, fd int32) (*vfs.FileDescription, *ebpffd.MapFD, error) {
	file := t.GetFile(fd)
	if file == nil {
		return nil, nil, linuxerr.EBADF
	}
	m, ok := file.Impl().(*ebpffd.MapFD)
	if !ok {
		file.DecRef(t)
		return nil, nil, linuxerr.EINVAL
	}
	return file, m, nil
}

// copyInKey is __bpf_copy_key: key_size bytes, or no key at all for a map
// without keys.
func copyInKey(t *kernel.Task, ptr uint64, keySize uint32) ([]byte, error) {
	if keySize == 0 {
		if ptr != 0 {
			return nil, linuxerr.EINVAL
		}
		return nil, nil
	}
	key := make([]byte, keySize)
	if _, err := t.CopyInBytes(hostarch.Addr(ptr), key); err != nil {
		return nil, err
	}
	return key, nil
}

// elemAttr is the attr of the element commands.
type elemAttr struct {
	fd    int32
	key   uint64
	value uint64 // value or next_key
	flags uint64
}

func decodeElemAttr(attr []byte) elemAttr {
	return elemAttr{
		fd:    int32(le.Uint32(attr[0:])),
		key:   le.Uint64(attr[8:]),
		value: le.Uint64(attr[16:]),
		flags: le.Uint64(attr[24:]),
	}
}

// bpfMapLookup is BPF_MAP_LOOKUP_ELEM.
func bpfMapLookup(t *kernel.Task, attr []byte) error {
	if err := checkAttr(attr, attrElemEnd); err != nil {
		return err
	}
	a := decodeElemAttr(attr)
	file, mfd, err := mapFromFD(t, a.fd)
	if err != nil {
		return err
	}
	defer file.DecRef(t)
	if !file.IsReadable() {
		return linuxerr.EPERM
	}
	// bpf_map_check_op_flags: BPF_F_LOCK needs a spin lock in the value, and
	// BPF_F_CPU is newer than the 7.0 control.
	if a.flags != 0 {
		return linuxerr.EINVAL
	}
	m := mfd.Map().Impl()
	key, err := copyInKey(t, a.key, m.Spec().KeySize)
	if err != nil {
		return err
	}
	value := make([]byte, m.ValueSizeUser())
	if err := m.Lookup(key, value, a.flags); err != nil {
		return err
	}
	if _, err := t.CopyOutBytes(hostarch.Addr(a.value), value); err != nil {
		return err
	}
	return nil
}

// bpfMapUpdate is BPF_MAP_UPDATE_ELEM.
func bpfMapUpdate(t *kernel.Task, attr []byte) error {
	if err := checkAttr(attr, attrElemEnd); err != nil {
		return err
	}
	a := decodeElemAttr(attr)
	file, mfd, err := mapFromFD(t, a.fd)
	if err != nil {
		return err
	}
	defer file.DecRef(t)
	if !file.IsWritable() {
		return linuxerr.EPERM
	}
	m := mfd.Map().Impl()
	// The flag checks are the map's: BPF_F_LOCK and anything above BPF_EXIST
	// are EINVAL.
	key, err := copyInKey(t, a.key, m.Spec().KeySize)
	if err != nil {
		return err
	}
	value := make([]byte, m.ValueSizeUser())
	if len(value) > 0 {
		if _, err := t.CopyInBytes(hostarch.Addr(a.value), value); err != nil {
			return err
		}
	}
	return m.Update(key, value, a.flags)
}

// bpfMapDelete is BPF_MAP_DELETE_ELEM.
func bpfMapDelete(t *kernel.Task, attr []byte) error {
	if err := checkAttr(attr, attrDeleteEnd); err != nil {
		return err
	}
	a := decodeElemAttr(attr)
	file, mfd, err := mapFromFD(t, a.fd)
	if err != nil {
		return err
	}
	defer file.DecRef(t)
	if !file.IsWritable() {
		return linuxerr.EPERM
	}
	m := mfd.Map().Impl()
	key, err := copyInKey(t, a.key, m.Spec().KeySize)
	if err != nil {
		return err
	}
	return m.Delete(key)
}

// bpfMapNextKey is BPF_MAP_GET_NEXT_KEY.
func bpfMapNextKey(t *kernel.Task, attr []byte) error {
	if err := checkAttr(attr, attrNextKeyEnd); err != nil {
		return err
	}
	a := decodeElemAttr(attr)
	file, mfd, err := mapFromFD(t, a.fd)
	if err != nil {
		return err
	}
	defer file.DecRef(t)
	if !file.IsReadable() {
		return linuxerr.EPERM
	}
	m := mfd.Map().Impl()
	keySize := m.Spec().KeySize
	var key []byte
	if a.key != 0 {
		if key, err = copyInKey(t, a.key, keySize); err != nil {
			return err
		}
	}
	next := make([]byte, keySize)
	if err := m.NextKey(key, next); err != nil {
		return err
	}
	_, err = t.CopyOutBytes(hostarch.Addr(a.value), next)
	return err
}

// objPath is the path of BPF_OBJ_PIN and BPF_OBJ_GET.
type objAttr struct {
	pathname  uint64
	bpfFD     uint32
	flags     uint32
	pathFD    int32
	dirFDUsed int32
}

// decodeObjAttr decodes the BPF_OBJ_* attr and makes the checks the two
// commands share (CHECK_ATTR and the BPF_F_PATH_FD rule).
func decodeObjAttr(attr []byte) (objAttr, error) {
	if err := checkAttr(attr, attrObjEnd); err != nil {
		return objAttr{}, err
	}
	a := objAttr{
		pathname: le.Uint64(attr[0:]),
		bpfFD:    le.Uint32(attr[8:]),
		flags:    le.Uint32(attr[12:]),
		pathFD:   int32(le.Uint32(attr[16:])),
	}
	// path_fd has to be accompanied by BPF_F_PATH_FD.
	if a.flags&linux.BPF_F_PATH_FD == 0 && a.pathFD != 0 {
		return objAttr{}, linuxerr.EINVAL
	}
	a.dirFDUsed = linux.AT_FDCWD
	if a.flags&linux.BPF_F_PATH_FD != 0 {
		a.dirFDUsed = a.pathFD
	}
	return a, nil
}

// bpfObjPin is BPF_OBJ_PIN (bpf_obj_pin_user, bpf_obj_do_pin).
func bpfObjPin(t *kernel.Task, attr []byte) error {
	a, err := decodeObjAttr(attr)
	if err != nil {
		return err
	}
	if a.flags&^linux.BPF_F_PATH_FD != 0 {
		return linuxerr.EINVAL
	}

	// bpf_fd_probe_obj: a map, a program, or EINVAL.
	var pinned bpffs.Pinned
	file := t.GetFile(int32(a.bpfFD))
	if file == nil {
		return linuxerr.EINVAL
	}
	switch impl := file.Impl().(type) {
	case *ebpffd.MapFD:
		pinned.Map = impl.Map()
		pinned.Map.IncRef()
	case *ebpffd.ProgramFD:
		pinned.Prog = impl.Program()
		pinned.Prog.IncRef()
	default:
		file.DecRef(t)
		return linuxerr.EINVAL
	}
	file.DecRef(t)
	drop := func() {
		if pinned.Map != nil {
			pinned.Map.DecRef(t)
		} else {
			pinned.Prog.DecRef()
		}
	}

	if err := pinPath(t, a, pinned); err != nil {
		drop()
		return err
	}
	return nil
}

// pinPath resolves the path as start_creating_user_path does and pins.
func pinPath(t *kernel.Task, a objAttr, pinned bpffs.Pinned) error {
	path, err := t.CopyInString(hostarch.Addr(a.pathname), linux.PATH_MAX)
	if err != nil {
		return err
	}
	if path == "" {
		return linuxerr.ENOENT
	}
	trimmed := strings.TrimRight(path, "/")
	mustBeDir := trimmed != path
	var dir, base string
	switch i := strings.LastIndexByte(trimmed, '/'); {
	case trimmed == "":
		return linuxerr.EEXIST // "/"
	case i < 0:
		dir, base = ".", trimmed
	case i == 0:
		dir, base = "/", trimmed[1:]
	default:
		dir, base = trimmed[:i], trimmed[i+1:]
	}
	if base == "." || base == ".." {
		return linuxerr.EEXIST
	}

	vfsObj := t.Kernel().VFS()
	creds := t.Credentials()
	dirPop, err := getTaskPathOperation(t, a.dirFDUsed, fspath.Parse(dir), disallowEmptyPath, followFinalSymlink, 0)
	if err != nil {
		return err
	}
	defer dirPop.Release(t)
	parent, err := vfsObj.GetDentryAt(t, creds, &dirPop.pop, &vfs.GetDentryOptions{CheckSearchable: true})
	if err != nil {
		return err
	}
	defer parent.DecRef(t)

	// The name must not exist.
	fullPop, err := getTaskPathOperation(t, a.dirFDUsed, fspath.Parse(trimmed), disallowEmptyPath, nofollowFinalSymlink, 0)
	if err != nil {
		return err
	}
	defer fullPop.Release(t)
	switch existing, err := vfsObj.GetDentryAt(t, creds, &fullPop.pop, &vfs.GetDentryOptions{}); {
	case err == nil:
		existing.DecRef(t)
		return linuxerr.EEXIST
	case !linuxerr.Equals(linuxerr.ENOENT, err):
		return err
	}
	if mustBeDir {
		return linuxerr.ENOENT
	}
	if !bpffs.IsDir(parent) {
		return linuxerr.EPERM
	}
	mode := linux.FileMode(0600) &^ linux.FileMode(t.FSContext().Umask())
	return bpffs.Pin(t, creds, parent, base, mode, pinned)
}

// bpfObjGet is BPF_OBJ_GET (bpf_obj_get_user, bpf_obj_do_get).
func bpfObjGet(t *kernel.Task, attr []byte) (uintptr, error) {
	a, err := decodeObjAttr(attr)
	if err != nil {
		return 0, err
	}
	if a.bpfFD != 0 || a.flags&^(linux.BPF_OBJ_FLAG_MASK|linux.BPF_F_PATH_FD) != 0 {
		return 0, linuxerr.EINVAL
	}
	accMode, err := mapFileFlags(a.flags)
	if err != nil {
		return 0, err
	}
	var ats vfs.AccessTypes
	switch accMode {
	case linux.O_RDONLY:
		ats = vfs.MayRead
	case linux.O_WRONLY:
		ats = vfs.MayWrite
	default:
		ats = vfs.MayRead | vfs.MayWrite
	}

	path, err := copyInPath(t, hostarch.Addr(a.pathname))
	if err != nil {
		return 0, err
	}
	tpop, err := getTaskPathOperation(t, a.dirFDUsed, path, disallowEmptyPath, followFinalSymlink, 0)
	if err != nil {
		return 0, err
	}
	defer tpop.Release(t)
	vd, err := t.Kernel().VFS().GetDentryAt(t, t.Credentials(), &tpop.pop, &vfs.GetDentryOptions{})
	if err != nil {
		return 0, err
	}
	defer vd.DecRef(t)
	pinned, err := bpffs.ObjectOf(t, t.Credentials(), vd, ats)
	if err != nil {
		return 0, err
	}

	var file *vfs.FileDescription
	if pinned.Map != nil {
		defer pinned.Map.DecRef(t)
		file, err = ebpffd.NewMapFD(t, t.Kernel().VFS(), accMode, pinned.Map)
	} else {
		defer pinned.Prog.DecRef()
		file, err = ebpffd.New(t, t.Kernel().VFS(), uint32(linux.O_RDWR), pinned.Prog)
	}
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

// bpfProgGetFDByID is BPF_PROG_GET_FD_BY_ID (bpf_prog_get_fd_by_id,
// kernel/bpf/syscall.c, Linux 6.x): a new fd for the program with the ID.
// Programs restored from a checkpoint are not registered (ENOENT).
func bpfProgGetFDByID(t *kernel.Task, reg *ebpf.Registry, attr []byte) (uintptr, error) {
	// BPF_PROG_GET_FD_BY_ID_LAST_FIELD is next_id (prog_id at 0, next_id at
	// 4): open_flags, used only for maps, fails CHECK_ATTR before the
	// capability check.
	if err := checkAttr(attr, 8); err != nil {
		return 0, err
	}
	if !t.HasRootCapability(linux.CAP_SYS_ADMIN) {
		return 0, linuxerr.EPERM
	}
	prog, ok := reg.ProgByID(le.Uint32(attr[0:]))
	if !ok {
		return 0, linuxerr.ENOENT
	}
	// The fd takes its own reference; drop the lookup's.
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

// bpfObjGetInfo is BPF_OBJ_GET_INFO_BY_FD (bpf_map_get_info_by_fd,
// bpf_prog_get_info_by_fd): the info length rules are those of
// bpf_check_uarg_tail_zero, and the bytes the kernel does not set come back
// as the caller sent them.
func bpfObjGetInfo(t *kernel.Task, attr []byte, attrAddr hostarch.Addr) error {
	if err := checkAttr(attr, attrInfoEnd); err != nil {
		return err
	}
	fd := int32(le.Uint32(attr[0:]))
	infoLen := le.Uint32(attr[4:])
	infoPtr := hostarch.Addr(le.Uint64(attr[8:]))
	file := t.GetFile(fd)
	if file == nil {
		return linuxerr.EBADFD
	}
	defer file.DecRef(t)

	var size, expect uint32
	switch file.Impl().(type) {
	case *ebpffd.ProgramFD:
		size, expect = progInfoSize, progInfoExpect
	case *ebpffd.MapFD:
		size, expect = mapInfoSize, mapInfoExpect
	default:
		return linuxerr.EINVAL
	}
	if infoLen > uint32(hostarch.PageSize) {
		return linuxerr.E2BIG
	}
	if infoLen > expect {
		tail := make([]byte, infoLen-expect)
		if _, err := t.CopyInBytes(infoPtr+hostarch.Addr(expect), tail); err != nil {
			return err
		}
		for _, b := range tail {
			if b != 0 {
				return linuxerr.E2BIG
			}
		}
	}
	n := infoLen
	if n > size {
		n = size
	}
	info := make([]byte, size)
	if n > 0 {
		if _, err := t.CopyInBytes(infoPtr, info[:n]); err != nil {
			return err
		}
	}

	var err error
	switch impl := file.Impl().(type) {
	case *ebpffd.ProgramFD:
		err = fillProgInfo(t, impl.Program(), info)
	case *ebpffd.MapFD:
		err = fillMapInfo(impl.Map(), info)
	}
	if err != nil {
		return err
	}
	if n > 0 {
		if _, err := t.CopyOutBytes(infoPtr, info[:n]); err != nil {
			return err
		}
	}
	var out [4]byte
	le.PutUint32(out[:], n)
	_, err = t.CopyOutBytes(attrAddr+4, out[:])
	return err
}

func fillMapInfo(obj *ebpffd.Map, info []byte) error {
	m := obj.Impl()
	spec := m.Spec()
	// The hash of a frozen map: not supported.
	if le.Uint64(info[88:]) != 0 {
		return linuxerr.EINVAL
	}
	if le.Uint32(info[96:]) != 0 {
		return linuxerr.EINVAL
	}
	le.PutUint32(info[0:], uint32(spec.Type))
	le.PutUint32(info[4:], obj.ID())
	le.PutUint32(info[8:], spec.KeySize)
	le.PutUint32(info[12:], spec.ValueSize)
	le.PutUint32(info[16:], spec.MaxEntries)
	// map_flags keep the permanent flags: the access bits belong to the fd.
	le.PutUint32(info[20:], m.Flags()&^(linux.BPF_F_RDONLY|linux.BPF_F_WRONLY))
	copy(info[24:40], spec.Name[:])
	le.PutUint64(info[80:], 0) // map_extra
	return nil
}

func fillProgInfo(t *kernel.Task, prog *ebpf.Program, info []byte) error {
	le.PutUint32(info[0:], uint32(prog.ProgType()))
	le.PutUint32(info[4:], uint32(prog.ID()))
	tag := prog.Tag()
	copy(info[8:16], tag[:])
	le.PutUint64(info[40:], uint64(prog.LoadTime()))
	le.PutUint32(info[48:], prog.CreatedByUID())
	le.PutUint32(info[216:], prog.VerifiedInsns())
	// map_ids: the room is what the caller put in nr_map_ids; the count is
	// always the number of maps.
	mapIDs := prog.MapIDs()
	room := le.Uint32(info[52:])
	le.PutUint32(info[52:], uint32(len(mapIDs)))
	if room > uint32(len(mapIDs)) {
		room = uint32(len(mapIDs))
	}
	if room != 0 {
		out := make([]byte, 4*room)
		for i := uint32(0); i < room; i++ {
			le.PutUint32(out[4*i:], mapIDs[i])
		}
		if _, err := t.CopyOutBytes(hostarch.Addr(le.Uint64(info[56:])), out); err != nil {
			return linuxerr.EFAULT
		}
	}
	name := prog.Name()
	copy(info[64:80], name[:])
	if prog.GPLCompatible() {
		info[84] |= 1
	} else {
		info[84] &^= 1
	}

	if !bpfCapable(t, linux.CAP_BPF) {
		// !bpf_capable(): no sizes, no addresses.
		for _, off := range []int{16, 20, 104, 108} {
			le.PutUint32(info[off:], 0)
		}
		return nil
	}
	// Not JITed: no jited_prog_insns, no per-function lengths and ksyms to
	// copy. xlated: the instructions as loaded.
	le.PutUint32(info[16:], 0)
	xlated := prog.InstructionBytes()
	ulen := le.Uint32(info[20:])
	le.PutUint32(info[20:], uint32(len(xlated)))
	if ulen != 0 && le.Uint64(info[32:]) != 0 {
		if t.HasRootCapability(linux.CAP_PERFMON) || t.HasRootCapability(linux.CAP_SYS_ADMIN) {
			if int(ulen) > len(xlated) {
				ulen = uint32(len(xlated))
			}
			if _, err := t.CopyOutBytes(hostarch.Addr(le.Uint64(info[32:])), xlated[:ulen]); err != nil {
				return err
			}
		} else {
			le.PutUint64(info[32:], 0)
		}
	}
	le.PutUint32(info[104:], 1) // nr_jited_ksyms
	le.PutUint32(info[108:], 1) // nr_jited_func_lens
	// The program's tag, once.
	ulen = le.Uint32(info[180:])
	le.PutUint32(info[180:], 1)
	if ulen != 0 && le.Uint64(info[184:]) != 0 {
		if _, err := t.CopyOutBytes(hostarch.Addr(le.Uint64(info[184:])), tag[:]); err != nil {
			return err
		}
	}
	return nil
}

// licenseIsGPLCompatible is license_is_gpl_compatible (include/linux/license.h).
func licenseIsGPLCompatible(license string) bool {
	switch license {
	case "GPL", "GPL v2", "GPL and additional rights", "Dual BSD/GPL", "Dual MIT/GPL", "Dual MPL/GPL":
		return true
	}
	return false
}
