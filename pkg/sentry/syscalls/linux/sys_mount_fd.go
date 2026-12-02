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
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/fsconfigfd"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/mountfd"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// FSOpen implements Linux syscall fsopen(2).
func FSOpen(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	fsnameAddr := args[0].Pointer()
	flags := args[1].Uint()

	if flags&^linux.FSOPEN_CLOEXEC != 0 {
		return 0, nil, linuxerr.EINVAL
	}

	// Must have CAP_SYS_ADMIN in the current mount namespace's associated user
	// namespace.
	creds := t.Credentials()
	if !creds.HasCapabilityIn(linux.CAP_SYS_ADMIN, t.MountNamespace().Owner) {
		return 0, nil, linuxerr.EPERM
	}

	fsname, err := t.CopyInString(fsnameAddr, int(hostarch.PageSize))
	if err != nil {
		return 0, nil, err
	}

	vfsObj := t.Kernel().VFS()
	fileFlags := uint32(linux.O_RDWR)
	file, err := fsconfigfd.New(t, vfsObj, fsname, fileFlags)
	if err != nil {
		return 0, nil, err
	}
	defer file.DecRef(t)
	fsfd, err := t.NewFDFrom(0, file, kernel.FDFlags{
		CloseOnExec: flags&linux.FSOPEN_CLOEXEC == linux.FSOPEN_CLOEXEC,
	})
	if err != nil {
		return 0, nil, err
	}

	return uintptr(fsfd), nil, nil
}

func paramFromFSConfigArgs(t *kernel.Task, cmd uint32, valueAddr hostarch.Addr, aux int32) (*fsconfigfd.FSParameter, error) {
	var value fsconfigfd.FSValue
	switch cmd {
	case linux.FSCONFIG_SET_FLAG:
		if valueAddr != 0 || aux != 0 {
			return nil, linuxerr.EINVAL
		}

		value = fsconfigfd.FSValueFlag{}
	case linux.FSCONFIG_SET_STRING:
		if aux != 0 {
			return nil, linuxerr.EINVAL
		}
		str, err := t.CopyInString(valueAddr, int(hostarch.PageSize))
		if err != nil {
			return nil, err
		}

		value = fsconfigfd.FSValueString(str)
	case linux.FSCONFIG_SET_BINARY:
		fallthrough
	case linux.FSCONFIG_SET_FD:
		fallthrough
	case linux.FSCONFIG_SET_PATH:
		fallthrough
	case linux.FSCONFIG_SET_PATH_EMPTY:
		return nil, linuxerr.EINVAL
	case linux.FSCONFIG_CMD_CREATE:
		fallthrough
	case linux.FSCONFIG_CMD_CREATE_EXCL:
		fallthrough
	case linux.FSCONFIG_CMD_RECONFIGURE:
		return nil, nil
	default:
		return nil, linuxerr.EINVAL
	}

	param := fsconfigfd.FSParameter{
		Value: value,
		// TODO(b/513024543): support non-flag/non-string parameters, which will include using DirFd
		DirFd: -1,
	}

	return &param, nil
}

// FSConfig implements Linux syscall fsconfig(2).
func FSConfig(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	fd := args[0].Int()
	cmd := args[1].Uint()
	keyAddr := args[2].Pointer()
	valueAddr := args[3].Pointer()
	aux := args[4].Int()

	file := t.GetFile(fd)
	if file == nil {
		return 0, nil, linuxerr.EBADF
	}
	defer file.DecRef(t)

	fsfd, ok := file.Impl().(*fsconfigfd.Fd)
	if !ok {
		return 0, nil, linuxerr.EINVAL
	}

	// First, is this a request to set a parameter (FSCONFIG_SET_*)?
	param, err := paramFromFSConfigArgs(t, cmd, valueAddr, aux)
	if err != nil {
		return 0, nil, err
	}

	if param != nil {
		// FSCONFIG_SET_*: copy in the key and set the parameter
		key, err := t.CopyInString(keyAddr, int(hostarch.PageSize))
		if err != nil {
			return 0, nil, err
		}
		err = fsfd.SetParam(key, *param)
		return 0, nil, err
	}

	vfsObj := t.Kernel().VFS()
	switch cmd {
	case linux.FSCONFIG_CMD_CREATE:
		// FSCONFIG_CMD_CREATE: create a detached mount

		// CAP_SYS_ADMIN check performed in fsfd.DoCmdCreate().
		err := fsfd.DoCmdCreate(t, vfsObj)
		return 0, nil, err
	case linux.FSCONFIG_CMD_RECONFIGURE:
		// FSCONFIG_CMD_RECONFIGURE: reconfigure the underlying filesystem

		// CAP_SYS_ADMIN check performed in fsfd.DoCmdReconfigure().
		err := fsfd.DoCmdReconfigure(t, vfsObj)
		return 0, nil, err
	default:
		return 0, nil, linuxerr.EINVAL
	}

	// TODO(b/513024543): support FSCONFIG_CMD_CREATE_EXCL
}

var fsmountValidAttrFlags = uint32(linux.MOUNT_ATTR_RDONLY | linux.MOUNT_ATTR_NOSUID | linux.MOUNT_ATTR_NODEV | linux.MOUNT_ATTR_NOEXEC | linux.MOUNT_ATTR__ATIME)

func parseAttrFlagsIntoMountOpts(attrFlags uint32, opts *vfs.MountOptions) {
	if attrFlags&linux.MOUNT_ATTR_RDONLY == linux.MOUNT_ATTR_RDONLY {
		opts.ReadOnly = true
	}
	if attrFlags&linux.MOUNT_ATTR_NOSUID == linux.MOUNT_ATTR_NOSUID {
		opts.Flags.NoSUID = true
	}
	if attrFlags&linux.MOUNT_ATTR_NODEV == linux.MOUNT_ATTR_NODEV {
		opts.Flags.NoDev = true
	}
	if attrFlags&linux.MOUNT_ATTR_NOEXEC == linux.MOUNT_ATTR_NOEXEC {
		opts.Flags.NoExec = true
	}
	if attrFlags&linux.MOUNT_ATTR__ATIME == linux.MOUNT_ATTR_NOATIME {
		opts.Flags.NoATime = true
	}
}

// FSMount implements Linux syscall fsmount(2).
func FSMount(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	fd := args[0].Int()
	flags := args[1].Uint()
	attrFlags := args[2].Uint()

	if flags&^linux.FSMOUNT_CLOEXEC != 0 {
		return 0, nil, linuxerr.EINVAL
	}

	if attrFlags&^fsmountValidAttrFlags != 0 {
		return 0, nil, linuxerr.EINVAL
	}

	// Must have CAP_SYS_ADMIN in the current mount namespace's associated user
	// namespace.
	creds := t.Credentials()
	if !creds.HasCapabilityIn(linux.CAP_SYS_ADMIN, t.MountNamespace().Owner) {
		return 0, nil, linuxerr.EPERM
	}

	file := t.GetFile(fd)
	if file == nil {
		return 0, nil, linuxerr.EBADF
	}
	defer file.DecRef(t)

	fsfd, ok := file.Impl().(*fsconfigfd.Fd)
	if !ok {
		return 0, nil, linuxerr.EINVAL
	}

	fsTypeName, opts, err := fsfd.PeekFilesystem()
	if err != nil {
		return 0, nil, err
	}

	// Parse mount options specified in attrFlags
	parseAttrFlagsIntoMountOpts(attrFlags, &opts)
	if t.Kernel().VFS().MountTooRevealing(t, fsTypeName, &opts) {
		return 0, nil, linuxerr.EPERM
	}

	// Fetch the previously-instantiated filesystem
	fs, root, err := fsfd.GetFilesystem()
	if err != nil {
		return 0, nil, err
	}

	// Create the mount, which we will place at the root of a new anonymous mount namespace
	mountNs := t.Kernel().VFS().NewMountNamespaceFrom(t, creds, fs, root, &opts, t.Kernel(), true /* anon */)

	// Create the mount object fd
	mountFile, err := mountfd.New(t, mountNs, linux.O_RDONLY)
	if err != nil {
		return 0, nil, err
	}
	defer mountFile.DecRef(t)
	mountFd, err := t.NewFDFrom(0, mountFile, kernel.FDFlags{
		CloseOnExec: flags&linux.FSMOUNT_CLOEXEC == linux.FSMOUNT_CLOEXEC,
	})
	if err != nil {
		return 0, nil, err
	}

	return uintptr(mountFd), nil, nil
}

const supportedMoveMountFlags = linux.MOVE_MOUNT_F_EMPTY_PATH | linux.MOVE_MOUNT_T_EMPTY_PATH | linux.MOVE_MOUNT_F_SYMLINKS | linux.MOVE_MOUNT_T_SYMLINKS

// MoveMount implements Linux syscall move_mount(2).
func MoveMount(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	fromDirfd := args[0].Int()
	fromAddr := args[1].Pointer()
	toDirfd := args[2].Int()
	toAddr := args[3].Pointer()
	flags := args[4].Uint()

	// TODO(b/270247637): gVisor does not yet support automount, so
	// MOVE_MOUNT_*_AUTOMOUNTS flags are a no-op.
	flags &= ^(uint32(linux.MOVE_MOUNT_F_AUTOMOUNTS | linux.MOVE_MOUNT_T_AUTOMOUNTS))

	if flags&^supportedMoveMountFlags != 0 {
		return 0, nil, linuxerr.EINVAL
	}

	// Must have CAP_SYS_ADMIN in the current mount namespace's associated user
	// namespace.
	creds := t.Credentials()
	if !creds.HasCapabilityIn(linux.CAP_SYS_ADMIN, t.MountNamespace().Owner) {
		return 0, nil, linuxerr.EPERM
	}
	if err := t.LandlockDomain().CheckMountChange(); err != nil {
		return 0, nil, err
	}

	fromPath, err := copyInPath(t, fromAddr)
	if err != nil {
		return 0, nil, err
	}
	from, err := getTaskPathOperation(t, fromDirfd, fromPath, shouldAllowEmptyPath(flags&linux.MOVE_MOUNT_F_EMPTY_PATH != 0), shouldFollowFinalSymlink(flags&linux.MOVE_MOUNT_F_SYMLINKS != 0), 0)
	if err != nil {
		return 0, nil, err
	}
	defer from.Release(t)
	toPath, err := copyInPath(t, toAddr)
	if err != nil {
		return 0, nil, err
	}
	to, err := getTaskPathOperation(t, toDirfd, toPath, shouldAllowEmptyPath(flags&linux.MOVE_MOUNT_T_EMPTY_PATH != 0), shouldFollowFinalSymlink(flags&linux.MOVE_MOUNT_T_SYMLINKS != 0), 0)
	if err != nil {
		return 0, nil, err
	}
	defer to.Release(t)

	// Re-attach the mount to the destination mountpoint
	vfsObj := t.Kernel().VFS()
	err = vfsObj.MoveMountAt(t, creds, t.MountNamespace(), &from.pop, &to.pop)
	if err != nil {
		return 0, nil, err
	}
	return 0, nil, nil
}

// OpenTree implements Linux syscall open_tree(2).
func OpenTree(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	dirfd := args[0].Int()
	fromAddr := args[1].Pointer()
	flags := args[2].Uint()

	// TODO(b/270247637): gVisor does not yet support automount, so
	// AT_NO_AUTOMOUNT flag is a no-op.
	flags &= ^(uint32(linux.AT_NO_AUTOMOUNT))

	if flags&^(linux.AT_EMPTY_PATH|linux.AT_SYMLINK_NOFOLLOW|linux.OPEN_TREE_CLOEXEC|linux.OPEN_TREE_CLONE|linux.AT_RECURSIVE) != 0 {
		return 0, nil, linuxerr.EINVAL
	}

	recursive := flags&linux.AT_RECURSIVE == linux.AT_RECURSIVE
	clone := flags&linux.OPEN_TREE_CLONE == linux.OPEN_TREE_CLONE
	noFollow := flags&linux.AT_SYMLINK_NOFOLLOW == linux.AT_SYMLINK_NOFOLLOW
	emptyPath := flags&linux.AT_EMPTY_PATH == linux.AT_EMPTY_PATH
	closeOnExec := flags&linux.OPEN_TREE_CLOEXEC == linux.OPEN_TREE_CLOEXEC

	// AT_RECURSIVE requires OPEN_TREE_CLONE
	if recursive && !clone {
		return 0, nil, linuxerr.EINVAL
	}

	// OPEN_TREE_CLONE: Must have CAP_SYS_ADMIN in the current mount namespace's
	// associated user namespace.
	creds := t.Credentials()
	if clone && !creds.HasCapabilityIn(linux.CAP_SYS_ADMIN, t.MountNamespace().Owner) {
		return 0, nil, linuxerr.EPERM
	}

	// Lookup the specified path
	fromPath, err := copyInPath(t, fromAddr)
	if err != nil {
		return 0, nil, err
	}
	from, err := getTaskPathOperation(t, dirfd, fromPath, shouldAllowEmptyPath(emptyPath), shouldFollowFinalSymlink(!noFollow), 0)
	if err != nil {
		return 0, nil, err
	}
	defer from.Release(t)

	vfsObj := t.Kernel().VFS()

	if clone {
		// OPEN_TREE_CLONE: clone the mount tree into an anonymous mount ns

		// Fetch the path's mount vd
		fromVd, err := vfsObj.GetDentryAt(t, t.Credentials(), &from.pop, &vfs.GetDentryOptions{})
		if err != nil {
			return 0, nil, err
		}
		defer fromVd.DecRef(t)

		// Clone the mount (or the mount tree, depending on AT_RECURSIVE) into a new anonymous NS
		anonNS, err := vfsObj.CloneTreeToAnonNS(t, t.MountNamespace(), fromVd, t.Kernel(), recursive)
		if err != nil {
			return 0, nil, err
		}

		// Construct a mountfd object
		mountFile, err := mountfd.New(t, anonNS, linux.O_RDONLY)
		if err != nil {
			return 0, nil, err
		}
		defer mountFile.DecRef(t)
		mountFd, err := t.NewFDFrom(0, mountFile, kernel.FDFlags{
			CloseOnExec: closeOnExec,
		})
		if err != nil {
			return 0, nil, err
		}
		return uintptr(mountFd), nil, nil
	}

	// No OPEN_TREE_CLONE: just return a normal O_PATH fd.
	openatFlags := uint32(linux.O_PATH)
	if noFollow {
		openatFlags |= linux.O_NOFOLLOW
	}
	file, err := vfsObj.OpenAt(t, t.Credentials(), &from.pop, &vfs.OpenOptions{Flags: openatFlags})
	if err != nil {
		return 0, nil, err
	}
	defer file.DecRef(t)

	fd, err := t.NewFDFrom(0, file, kernel.FDFlags{
		CloseOnExec: closeOnExec,
	})

	return uintptr(fd), nil, err
}

const (
	mountSetAttrValidFlags = linux.AT_EMPTY_PATH | linux.AT_SYMLINK_NOFOLLOW | linux.AT_NO_AUTOMOUNT | linux.AT_RECURSIVE
	// NODIRATIME is accepted and ignored, as it is by mount(2): directory
	// atime updates are not observable here.
	mountSetAttrValidAttrs = linux.MOUNT_ATTR_RDONLY | linux.MOUNT_ATTR_NOSUID | linux.MOUNT_ATTR_NODEV | linux.MOUNT_ATTR_NOEXEC | linux.MOUNT_ATTR__ATIME | linux.MOUNT_ATTR_NODIRATIME
)

// MountSetAttr implements Linux syscall mount_setattr(2).
//
// Attributes the Sentry cannot honour (MOUNT_ATTR_IDMAP, NOSYMFOLLOW) give
// EINVAL rather than ENOSYS: callers such as crun fall back to mount(2) only
// on those.
func MountSetAttr(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	rv, ctrl, err := mountSetAttr(t, args)
	if err != nil {
		t.Debugf("mount_setattr(%d, flags %#x, size %d): %v", args[0].Int(), args[2].Uint(), args[4].Uint64(), err)
	}
	return rv, ctrl, err
}

func mountSetAttr(t *kernel.Task, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	dirfd := args[0].Int()
	pathAddr := args[1].Pointer()
	flags := args[2].Uint()
	attrAddr := args[3].Pointer()
	size := args[4].Uint64()

	if flags&^uint32(mountSetAttrValidFlags) != 0 {
		return 0, nil, linuxerr.EINVAL
	}
	if size > hostarch.PageSize {
		return 0, nil, linuxerr.E2BIG
	}
	if size < linux.MOUNT_ATTR_SIZE_VER0 {
		return 0, nil, linuxerr.EINVAL
	}
	// Like copy_struct_from_user: bytes beyond the known struct must be zero.
	buf := make([]byte, size)
	if _, err := t.CopyInBytes(attrAddr, buf); err != nil {
		return 0, nil, err
	}
	for _, b := range buf[linux.MOUNT_ATTR_SIZE_VER0:] {
		if b != 0 {
			return 0, nil, linuxerr.E2BIG
		}
	}
	set := hostarch.ByteOrder.Uint64(buf[0:])
	clr := hostarch.ByteOrder.Uint64(buf[8:])
	propagation := hostarch.ByteOrder.Uint64(buf[16:])
	usernsFD := hostarch.ByteOrder.Uint64(buf[24:])

	t.Debugf("mount_setattr: set %#x clr %#x propagation %#x userns_fd %d", set, clr, propagation, usernsFD)
	// Clearing NOSYMFOLLOW is a no-op: no mount has it. crun does it on every remount.
	if set&^uint64(mountSetAttrValidAttrs) != 0 || clr&^uint64(mountSetAttrValidAttrs|linux.MOUNT_ATTR_NOSYMFOLLOW) != 0 || usernsFD != 0 {
		return 0, nil, linuxerr.EINVAL
	}
	// The atime type is a value in a field: clearing it must clear all of it,
	// and 0x70 is not a type. Setting a type implies clearing the old one.
	if c := clr & linux.MOUNT_ATTR__ATIME; c != 0 && c != linux.MOUNT_ATTR__ATIME {
		return 0, nil, linuxerr.EINVAL
	}
	if set&linux.MOUNT_ATTR__ATIME == linux.MOUNT_ATTR__ATIME {
		return 0, nil, linuxerr.EINVAL
	}
	switch propagation {
	case 0, linux.MS_SHARED, linux.MS_SLAVE, linux.MS_PRIVATE:
	default:
		return 0, nil, linuxerr.EINVAL
	}

	// CAP_SYS_ADMIN is checked by the VFS against the mount's namespace.
	if err := t.LandlockDomain().CheckMountChange(); err != nil {
		return 0, nil, err
	}

	path, err := copyInPath(t, pathAddr)
	if err != nil {
		return 0, nil, err
	}
	target, err := getTaskPathOperation(t, dirfd, path, shouldAllowEmptyPath(flags&linux.AT_EMPTY_PATH != 0), shouldFollowFinalSymlink(flags&linux.AT_SYMLINK_NOFOLLOW == 0), 0)
	if err != nil {
		return 0, nil, err
	}
	defer target.Release(t)

	attr := vfs.MountAttr{Set: set, Clr: clr, Propagation: uint32(propagation)}
	return 0, nil, t.Kernel().VFS().SetMountAttrAt(t, t.Credentials(), &target.pop, &attr, flags&linux.AT_RECURSIVE != 0)
}
