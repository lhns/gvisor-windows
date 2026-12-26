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

package bpffs

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// implStatFS implements kernfs.Inode.StatFS (simple_statfs).
type implStatFS struct{}

// StatFS implements kernfs.Inode.StatFS.
func (*implStatFS) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(linux.BPF_FS_MAGIC), nil
}

// dirInode is a bpffs directory (bpf_dir_iops: lookup, mkdir, rmdir, rename,
// unlink; no create, mknod, symlink or link). Each entry of its
// OrderedChildren owns a reference on the child, so a child outlives its
// dentries, and drops it when the entry goes.
type dirInode struct {
	inodeRefs
	implStatFS
	kernfs.InodeAlwaysValid
	kernfs.InodeAttrs
	kernfs.InodeNotAnonymous
	kernfs.InodeNotSymlink
	kernfs.InodeWatches
	kernfs.OrderedChildren
	kernfs.InodeFSOwned

	fs    *filesystem
	locks vfs.FileLocks
}

var _ kernfs.Inode = (*dirInode)(nil)

// Keep implements kernfs.Inode.Keep: the entries of a directory live in the tree
// until they are unlinked.
func (*dirInode) Keep() bool {
	return true
}

// Lookup implements kernfs.Inode.Lookup (bpf_lookup).
func (d *dirInode) Lookup(ctx context.Context, name string) (kernfs.Inode, error) {
	if hasDot(d, name) {
		return nil, linuxerr.EPERM
	}
	return d.OrderedChildren.Lookup(ctx, name)
}

// ownerFor returns the owner and mode of a new child of d
// (inode_init_owner): the creator, or the group of a setgid directory, which
// passes the setgid bit on to subdirectories.
func (d *dirInode) ownerFor(creds *auth.Credentials, mode linux.FileMode) (auth.KUID, auth.KGID, linux.FileMode) {
	gid := creds.FilesystemKGID
	if d.Mode()&linux.ModeSetGID != 0 {
		gid = d.GID()
		if mode.IsDir() {
			mode |= linux.ModeSetGID
		}
	}
	return creds.FilesystemKUID, gid, mode
}

// NewDir implements kernfs.Inode.NewDir (bpf_mkdir).
func (d *dirInode) NewDir(ctx context.Context, name string, opts vfs.MkdirOptions) (kernfs.Inode, error) {
	if hasDot(d, name) {
		return nil, linuxerr.EPERM
	}
	creds := auth.CredentialsFromContext(ctx)
	uid, gid, mode := d.ownerFor(creds, linux.ModeDirectory|(opts.Mode&07777))
	return d.OrderedChildren.Inserter(name, func() kernfs.Inode {
		child := &dirInode{fs: d.fs}
		child.InodeAttrs.InitWithIDs(ctx, uid, gid, linux.UNNAMED_MAJOR, d.fs.devMinor, d.fs.nextIno.Add(1), mode)
		child.OrderedChildren.Init(kernfs.OrderedChildrenOptions{Writable: true})
		child.InitRefs() // the entry's reference
		child.IncRef()   // the new dentry's
		d.IncLinks(1)
		d.InodeAttrs.TouchCMtime(ctx)
		return child
	})
}

// NewFile implements kernfs.Inode.NewFile: no ->create.
func (*dirInode) NewFile(context.Context, string, vfs.OpenOptions) (kernfs.Inode, error) {
	return nil, linuxerr.EACCES
}

// NewNode implements kernfs.Inode.NewNode: no ->mknod.
func (*dirInode) NewNode(context.Context, string, vfs.MknodOptions) (kernfs.Inode, error) {
	return nil, linuxerr.EPERM
}

// NewLink implements kernfs.Inode.NewLink. Hard links are not supported
// (Linux has simple_link).
func (*dirInode) NewLink(context.Context, string, kernfs.Inode) (kernfs.Inode, error) {
	return nil, linuxerr.EPERM
}

// NewSymlink implements kernfs.Inode.NewSymlink. Symlinks are not supported
// (Linux has bpf_symlink).
func (*dirInode) NewSymlink(context.Context, string, string) (kernfs.Inode, error) {
	return nil, linuxerr.EPERM
}

// Open implements kernfs.Inode.Open.
func (d *dirInode) Open(ctx context.Context, rp *vfs.ResolvingPath, kd *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd, err := kernfs.NewGenericDirectoryFD(rp.Mount(), kd, rp.Credentials(), &d.OrderedChildren, &d.locks, &opts, kernfs.GenericDirectoryFDOptions{
		SeekEnd: kernfs.SeekEndStaticEntries,
	})
	if err != nil {
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// Unlink implements kernfs.Inode.Unlink (simple_unlink).
func (d *dirInode) Unlink(ctx context.Context, name string, child kernfs.Inode) error {
	if err := d.OrderedChildren.Unlink(ctx, name, child); err != nil {
		return err
	}
	d.InodeAttrs.TouchCMtime(ctx)
	child.DecRef(ctx) // the entry's reference
	return nil
}

// RmDir implements kernfs.Inode.RmDir (simple_rmdir).
func (d *dirInode) RmDir(ctx context.Context, name string, child kernfs.Inode) error {
	if child.HasChildren() {
		return linuxerr.ENOTEMPTY
	}
	if err := d.OrderedChildren.RmDir(ctx, name, child); err != nil {
		return err
	}
	d.DecLinks()
	d.InodeAttrs.TouchCMtime(ctx)
	child.DecRef(ctx)
	return nil
}

// Rename implements kernfs.Inode.Rename (simple_rename; the VFS has made the
// RENAME_NOREPLACE and ancestor checks). A target is replaced if it has the
// type of the source and, for directories, is empty.
func (d *dirInode) Rename(ctx context.Context, oldname, newname string, child, dstDir kernfs.Inode) error {
	dst, ok := dstDir.(*dirInode)
	if !ok {
		return linuxerr.EXDEV
	}
	if hasDot(dst, newname) {
		return linuxerr.EPERM
	}
	srcIsDir := child.Mode().IsDir()
	var replaced kernfs.Inode
	if old, err := dst.OrderedChildren.Lookup(ctx, newname); err == nil {
		old.DecRef(ctx) // Lookup's reference
		if old == child {
			return nil
		}
		oldIsDir := old.Mode().IsDir()
		switch {
		case srcIsDir && !oldIsDir:
			return linuxerr.ENOTDIR
		case !srcIsDir && oldIsDir:
			return linuxerr.EISDIR
		case oldIsDir && old.HasChildren():
			return linuxerr.ENOTEMPTY
		}
		if err := dst.OrderedChildren.RemoveStatic(ctx, newname); err != nil {
			return err
		}
		replaced = old
	}
	if err := d.OrderedChildren.Rename(ctx, oldname, newname, child, dstDir); err != nil {
		return err
	}
	if replaced != nil {
		if replaced.Mode().IsDir() {
			dst.DecLinks()
		}
		replaced.DecRef(ctx) // the replaced entry's reference
	}
	if srcIsDir && dst != d {
		d.DecLinks()
		dst.IncLinks(1)
	}
	d.InodeAttrs.TouchCMtime(ctx)
	dst.InodeAttrs.TouchCMtime(ctx)
	return nil
}

// DecRef implements kernfs.Inode.DecRef.
func (d *dirInode) DecRef(ctx context.Context) {
	d.inodeRefs.DecRef(func() { d.destroy(ctx) })
}

// destroy runs when the mount (or the directory, once removed) is gone: the
// entries that are left drop their references.
func (d *dirInode) destroy(ctx context.Context) {
	var children []kernfs.Inode
	d.OrderedChildren.ForEachChild(func(_ string, child kernfs.Inode) {
		children = append(children, child)
	})
	d.OrderedChildren.Destroy(ctx)
	for _, c := range children {
		c.DecRef(ctx)
	}
}
