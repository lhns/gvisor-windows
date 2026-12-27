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

// Package bpffs implements bpffs, the filesystem on which eBPF maps and
// programs are pinned (ADR 0079).
//
// Ported from Linux kernel/bpf/inode.c (Linux a79543c1): one instance per
// mount, directories and pins, no regular files, no xattrs, no links, no BPF
// tokens (the delegate_* options are ignored). A pin holds a reference on its
// object.
//
// bpffs state is not checkpointable.
package bpffs

import (
	"strconv"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/ebpffd"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// Name is the user-visible filesystem name.
const Name = "bpf"

// FilesystemType implements vfs.FilesystemType.
type FilesystemType struct{}

// Name implements vfs.FilesystemType.Name.
func (*FilesystemType) Name() string {
	return Name
}

// Release implements vfs.FilesystemType.Release.
func (*FilesystemType) Release(context.Context) {}

// filesystem implements vfs.FilesystemImpl.
type filesystem struct {
	kernfs.Filesystem

	devMinor uint32
	// nextIno numbers the inodes (the root is 1).
	nextIno atomicbitops.Uint64
}

// GetFilesystem implements vfs.FilesystemType.GetFilesystem
// (bpf_init_fs_context, bpf_parse_param, bpf_fill_super). Options uid=, gid=
// and mode= are used; others are ignored, as the kernel does.
func (ft *FilesystemType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	uid, gid := creds.FilesystemKUID, creds.FilesystemKGID
	mode := linux.FileMode(0777)
	for _, kv := range vfs.GenericParseMountOptionsOrdered(opts.Data) {
		switch kv.Key {
		case "uid", "gid":
			n, err := strconv.ParseUint(kv.Value, 10, 32)
			if err != nil {
				return nil, nil, linuxerr.EINVAL
			}
			if kv.Key == "uid" {
				uid = creds.UserNamespace.MapToKUID(auth.UID(n))
				if !uid.Ok() {
					return nil, nil, linuxerr.EINVAL
				}
			} else {
				gid = creds.UserNamespace.MapToKGID(auth.GID(n))
				if !gid.Ok() {
					return nil, nil, linuxerr.EINVAL
				}
			}
		case "mode":
			n, err := strconv.ParseUint(kv.Value, 8, 32)
			if err != nil {
				return nil, nil, linuxerr.EINVAL
			}
			mode = linux.FileMode(n & 07777)
		}
	}

	devMinor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		return nil, nil, err
	}
	fs := &filesystem{devMinor: devMinor}
	fs.nextIno.Store(1)
	fs.VFSFilesystem().Init(vfsObj, ft, fs)

	root := &dirInode{fs: fs}
	root.InodeAttrs.InitWithIDs(ctx, uid, gid, linux.UNNAMED_MAJOR, devMinor, fs.nextIno.Add(0), linux.ModeDirectory|linux.ModeSticky|mode)
	root.OrderedChildren.Init(kernfs.OrderedChildrenOptions{Writable: true})
	root.InitRefs()
	rootD := &kernfs.Dentry{}
	rootD.InitRoot(&fs.Filesystem, root)
	return fs.VFSFilesystem(), rootD.VFSDentry(), nil
}

// Release implements vfs.FilesystemImpl.Release.
func (fs *filesystem) Release(ctx context.Context) {
	fs.VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(fs.devMinor)
	fs.Filesystem.Release(ctx)
}

// MountOptions implements vfs.FilesystemImpl.MountOptions.
func (fs *filesystem) MountOptions() string {
	return ""
}

// Pinned is the object of a pin: exactly one field is set.
type Pinned struct {
	Map  *ebpffd.Map
	Prog *ebpf.Program
}

// hasDot reports whether name is reserved: "Dots in names are reserved for
// future extensions" (bpf_lookup), unless the directory has no permission
// bits at all.
func hasDot(dir *dirInode, name string) bool {
	if dir.Mode().Permissions() == 0 && dir.Mode()&(linux.ModeSetUID|linux.ModeSetGID|linux.ModeSticky) == 0 {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			return true
		}
	}
	return false
}

// IsDir reports whether vd is a bpffs directory (dir->i_op == &bpf_dir_iops).
func IsDir(vd vfs.VirtualDentry) bool {
	d, ok := vd.Dentry().Impl().(*kernfs.Dentry)
	if !ok {
		return false
	}
	_, ok = d.Inode().(*dirInode)
	return ok
}

// Pin creates the pin name in the bpffs directory dir, holding the caller's
// reference on obj (bpf_obj_do_pin, vfs_mkobj, bpf_mkobj_ops). mode is the
// file mode after the umask. On error the reference stays with the caller.
func Pin(ctx context.Context, creds *auth.Credentials, dir vfs.VirtualDentry, name string, mode linux.FileMode, obj Pinned) error {
	d, ok := dir.Dentry().Impl().(*kernfs.Dentry)
	if !ok {
		return linuxerr.EPERM
	}
	parent, ok := d.Inode().(*dirInode)
	if !ok {
		return linuxerr.EPERM
	}
	if name == "" || name == "." || name == ".." {
		return linuxerr.EEXIST
	}
	if len(name) > linux.NAME_MAX {
		return linuxerr.ENAMETOOLONG
	}
	if hasDot(parent, name) {
		return linuxerr.EPERM
	}
	if old, err := parent.OrderedChildren.Lookup(ctx, name); err == nil {
		old.DecRef(ctx) // Lookup's reference
		return linuxerr.EEXIST
	}
	if err := parent.CheckPermissions(ctx, creds, vfs.MayWrite|vfs.MayExec); err != nil {
		return err
	}
	if err := dir.Mount().CheckBeginWrite(); err != nil {
		return err
	}
	defer dir.Mount().EndWrite()
	pin := parent.newPin(ctx, creds, mode, obj)
	if _, err := parent.OrderedChildren.Inserter(name, func() kernfs.Inode { return pin }); err != nil {
		pin.obj = Pinned{} // the object stays with the caller
		pin.DecRef(ctx)
		return err
	}
	parent.InodeAttrs.TouchCMtime(ctx)
	return nil
}

// ObjectOf returns the object of the pin at vd after checking that creds have
// the access ats on it (bpf_obj_do_get, bpf_any_get). It takes a reference on
// the object for the caller. A path that is not a pin is EACCES.
func ObjectOf(ctx context.Context, creds *auth.Credentials, vd vfs.VirtualDentry, ats vfs.AccessTypes) (Pinned, error) {
	d, ok := vd.Dentry().Impl().(*kernfs.Dentry)
	if !ok {
		return Pinned{}, linuxerr.EACCES
	}
	if err := d.Inode().CheckPermissions(ctx, creds, ats); err != nil {
		return Pinned{}, err
	}
	pin, ok := d.Inode().(*pinInode)
	if !ok {
		return Pinned{}, linuxerr.EACCES
	}
	if pin.obj.Map != nil {
		pin.obj.Map.IncRef()
	} else {
		pin.obj.Prog.IncRef()
	}
	return pin.obj, nil
}
