// Copyright 2019 The gVisor Authors.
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

package ext

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// dentry implements vfs.DentryImpl. Dentries are created on lookup and live
// as long as the filesystem (the image is immutable and bounded), so
// reference counting is a no-op.
type dentry struct {
	vfsd vfs.Dentry

	// parent and name are immutable; parent is nil for the root.
	parent *dentry
	name   string
	inode  *inode

	// dirMu protects children.
	dirMu    sync.RWMutex
	children map[string]*dentry
}

func (fs *filesystem) newRootDentry(in *inode) *dentry {
	d := &dentry{inode: in}
	d.vfsd.Init(d)
	return d
}

// IncRef implements vfs.DentryImpl.IncRef.
func (d *dentry) IncRef() {}

// TryIncRef implements vfs.DentryImpl.TryIncRef.
func (d *dentry) TryIncRef() bool { return true }

// DecRef implements vfs.DentryImpl.DecRef.
func (d *dentry) DecRef(ctx context.Context) {}

// InotifyWithParent implements vfs.DentryImpl.InotifyWithParent.
func (d *dentry) InotifyWithParent(ctx context.Context, events, cookie uint32, et vfs.EventType) {
	if d.inode.isDir() {
		events |= linux.IN_ISDIR
	}
	// Linux notifies the parent first.
	if d.parent != nil {
		d.parent.inode.watches.Notify(ctx, d.name, events, cookie, et, false)
	}
	d.inode.watches.Notify(ctx, "", events, cookie, et, false)
}

// Watches implements vfs.DentryImpl.Watches.
func (d *dentry) Watches() *vfs.Watches { return &d.inode.watches }

// OnZeroWatches implements vfs.DentryImpl.OnZeroWatches.
func (d *dentry) OnZeroWatches(ctx context.Context) {}

// LandlockSlot implements vfs.DentryImpl.LandlockSlot.
func (d *dentry) LandlockSlot() vfs.LandlockSlot { return &d.inode.landlock }

// lookup returns the child of d called name, creating its dentry if needed.
func (d *dentry) lookup(name string) (*dentry, error) {
	d.dirMu.RLock()
	child := d.children[name]
	d.dirMu.RUnlock()
	if child != nil {
		return child, nil
	}
	d.dirMu.Lock()
	defer d.dirMu.Unlock()
	if child := d.children[name]; child != nil {
		return child, nil
	}
	ino, err := d.inode.lookup(name)
	if err != nil {
		return nil, err
	}
	in, err := d.inode.fs.getInode(ino)
	if err != nil {
		return nil, err
	}
	child = &dentry{parent: d, name: name, inode: in}
	child.vfsd.Init(child)
	if d.children == nil {
		d.children = make(map[string]*dentry)
	}
	d.children[name] = child
	return child, nil
}

// open implements the open(2) of an existing file.
func (d *dentry) open(ctx context.Context, rp *vfs.ResolvingPath, opts *vfs.OpenOptions) (*vfs.FileDescription, error) {
	in := d.inode
	ats := vfs.AccessTypesForOpenFlags(opts)
	if err := in.checkPermissions(rp.Credentials(), ats); err != nil {
		return nil, err
	}
	ft := in.mode.FileType()
	if opts.FileExec && ft != linux.S_IFREG && ft != linux.S_IFLNK {
		return nil, linuxerr.EACCES
	}
	if err := vfs.CheckOpenFileType(ft, opts); err != nil {
		return nil, err
	}
	if ats.MayWrite() && ft != linux.S_IFCHR && ft != linux.S_IFBLK && ft != linux.S_IFIFO && ft != linux.S_IFSOCK {
		return nil, linuxerr.EROFS
	}
	if err := rp.CheckLandlockOpen(ctx, &d.vfsd, in.isDir(), opts); err != nil {
		return nil, err
	}
	mnt := rp.Mount()
	fdOpts := &vfs.FileDescriptionOptions{AllowDirectIO: true}
	switch ft {
	case linux.S_IFREG:
		fd := &regularFileFD{}
		fd.LockFD.Init(&in.locks)
		if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), mnt, &d.vfsd, fdOpts); err != nil {
			return nil, err
		}
		return &fd.vfsfd, nil
	case linux.S_IFDIR:
		if opts.Flags&linux.O_DIRECT != 0 {
			return nil, linuxerr.EINVAL
		}
		fd := &directoryFD{}
		fd.LockFD.Init(&in.locks)
		if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), mnt, &d.vfsd, fdOpts); err != nil {
			return nil, err
		}
		return &fd.vfsfd, nil
	case linux.S_IFLNK:
		// Opening a symlink needs O_PATH, which the VFS handles.
		return nil, linuxerr.ELOOP
	case linux.S_IFCHR:
		return rp.VirtualFilesystem().OpenDeviceSpecialFile(ctx, mnt, &d.vfsd, vfs.CharDevice, in.rdevMajor, in.rdevMinor, opts)
	case linux.S_IFBLK:
		return rp.VirtualFilesystem().OpenDeviceSpecialFile(ctx, mnt, &d.vfsd, vfs.BlockDevice, in.rdevMajor, in.rdevMinor, opts)
	default:
		// FIFOs and sockets: not supported on this filesystem.
		return nil, linuxerr.ENXIO
	}
}

// fileDescription is embedded by the file descriptions of this package.
type fileDescription struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.LockFD
}

func (fd *fileDescription) filesystem() *filesystem {
	return fd.vfsfd.Mount().Filesystem().Impl().(*filesystem)
}

func (fd *fileDescription) dentry() *dentry {
	return fd.vfsfd.Dentry().Impl().(*dentry)
}

func (fd *fileDescription) inode() *inode {
	return fd.dentry().inode
}

// Stat implements vfs.FileDescriptionImpl.Stat.
func (fd *fileDescription) Stat(ctx context.Context, opts vfs.StatOptions) (linux.Statx, error) {
	var stat linux.Statx
	fd.inode().statTo(&stat)
	return stat, nil
}

// SetStat implements vfs.FileDescriptionImpl.SetStat.
func (fd *fileDescription) SetStat(ctx context.Context, opts vfs.SetStatOptions) error {
	return linuxerr.EROFS
}

// StatFS implements vfs.FileDescriptionImpl.StatFS.
func (fd *fileDescription) StatFS(ctx context.Context) (linux.Statfs, error) {
	return fd.filesystem().statFS(), nil
}

// ListXattr implements vfs.FileDescriptionImpl.ListXattr.
func (fd *fileDescription) ListXattr(ctx context.Context, size uint64) ([]string, error) {
	return fd.inode().listXattr(nil)
}

// GetXattr implements vfs.FileDescriptionImpl.GetXattr.
func (fd *fileDescription) GetXattr(ctx context.Context, opts vfs.GetXattrOptions) (string, error) {
	return fd.inode().getXattr(nil, opts.Name)
}

// SetXattr implements vfs.FileDescriptionImpl.SetXattr.
func (fd *fileDescription) SetXattr(ctx context.Context, opts vfs.SetXattrOptions) error {
	return linuxerr.EROFS
}

// RemoveXattr implements vfs.FileDescriptionImpl.RemoveXattr.
func (fd *fileDescription) RemoveXattr(ctx context.Context, name string) error {
	return linuxerr.EROFS
}

// Sync implements vfs.FileDescriptionImpl.Sync.
func (*fileDescription) Sync(context.Context, vfs.SyncOptions) error { return nil }

// Release implements vfs.FileDescriptionImpl.Release.
func (*fileDescription) Release(ctx context.Context) {}
