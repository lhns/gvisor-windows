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

// Ported from Linux drivers/android/binder/rust_binderfs.c: binderfs_unlink, binderfs_rename, init_binder_features, binderfs_fill_super
// (mainline a79543c1).

package binderfs

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// implStatFS implements kernfs.Inode.StatFS.
type implStatFS struct{}

// StatFS implements kernfs.Inode.StatFS.
func (*implStatFS) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(linux.BINDERFS_SUPER_MAGIC), nil
}

// rootInode is the root directory of a binderfs mount. Its children are
// binder-control, features/ and the devices.
type rootInode struct {
	rootInodeRefs
	implStatFS
	kernfs.InodeAlwaysValid
	kernfs.InodeAttrs
	kernfs.InodeDirectoryNoNewChildren
	kernfs.InodeNotAnonymous
	kernfs.InodeNotSymlink
	kernfs.InodeTemporary
	kernfs.InodeWatches
	kernfs.OrderedChildren
	kernfs.InodeFSOwned

	fs    *filesystem
	locks vfs.FileLocks

	// control is binder-control, whose minor is released with the root;
	// features is features/. The root's entries own a reference on features
	// (it can be renamed) and on every device.
	control  *controlInode
	features kernfs.Inode
}

var _ kernfs.Inode = (*rootInode)(nil)

// populate adds binder-control and features/ (binderfs_binder_ctl_create,
// init_binder_features).
func (r *rootInode) populate(ctx context.Context, creds *auth.Credentials) error {
	fs := r.fs
	ft := fs.ft
	ft.mu.Lock()
	minor, err := ft.allocMinorLocked(fs.minorLimit)
	ft.mu.Unlock()
	if err != nil {
		return err
	}
	control := &controlInode{fs: fs, minor: minor}
	control.InodeAttrs.InitWithIDs(ctx, fs.rootUID, fs.rootGID, linux.UNNAMED_MAJOR, fs.devMinor, controlIno, linux.ModeCharacterDevice|0600)
	r.control = control // released by destroy

	// Contents as binder_features: transaction_report and freeze_notification
	// are off (ADR 0077).
	features := map[string]kernfs.Inode{}
	for name, on := range map[string]bool{
		"oneway_spam_detection": true,
		"extended_error":        true,
		"freeze_notification":   false,
		"transaction_report":    false,
	} {
		data := "0\n"
		if on {
			data = "1\n"
		}
		f := &featureFile{}
		f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.nextIno.Add(1), &vfs.StaticData{Data: data}, 0444)
		features[name] = f
	}
	dir := featuresDir{kernfs.NewStaticDir(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.nextIno.Add(1), 0755, features, kernfs.GenericDirectoryFDOptions{
		SeekEnd: kernfs.SeekEndStaticEntries,
	}).(*kernfs.StaticDirectory)}
	r.OrderedChildren.Populate(map[string]kernfs.Inode{controlName: control})
	// Dynamic, unlike binder-control: simple_rename can move it.
	if err := r.OrderedChildren.Insert("features", dir); err != nil {
		return err
	}
	r.features = dir
	r.IncLinks(1)
	return nil
}

// featuresDir is features/. Linux's directory has no rmdir, create or link
// operations, so those fail with EPERM or EACCES whatever the contents;
// kernfs would answer ENOTEMPTY and EPERM.
type featuresDir struct {
	*kernfs.StaticDirectory
}

// HasChildren implements kernfs.Inode.HasChildren.
func (featuresDir) HasChildren() bool {
	return false
}

// NewFile implements kernfs.Inode.NewFile: no ->create, so EACCES.
func (featuresDir) NewFile(context.Context, string, vfs.OpenOptions) (kernfs.Inode, error) {
	return nil, linuxerr.EACCES
}

// featureFile is a read-only file of features/. Like any binderfs inode, its
// attributes can be changed.
type featureFile struct {
	kernfs.DynamicBytesFile
}

// SetStat implements kernfs.Inode.SetStat.
func (f *featureFile) SetStat(ctx context.Context, fs *vfs.Filesystem, creds *auth.Credentials, opts vfs.SetStatOptions) error {
	return f.InodeAttrs.SetStat(ctx, fs, creds, opts)
}

// StatFS implements kernfs.Inode.StatFS.
func (*featureFile) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(linux.BINDERFS_SUPER_MAGIC), nil
}

// NewFile implements kernfs.Inode.NewFile: no ->create, so EACCES.
func (*rootInode) NewFile(context.Context, string, vfs.OpenOptions) (kernfs.Inode, error) {
	return nil, linuxerr.EACCES
}

// Open implements kernfs.Inode.Open.
func (r *rootInode) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd, err := kernfs.NewGenericDirectoryFD(rp.Mount(), d, rp.Credentials(), &r.OrderedChildren, &r.locks, &opts, kernfs.GenericDirectoryFDOptions{
		SeekEnd: kernfs.SeekEndZero,
	})
	if err != nil {
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// Unlink implements kernfs.Inode.Unlink: devices go away, binder-control and
// features/ stay (binderfs_unlink).
func (r *rootInode) Unlink(ctx context.Context, name string, child kernfs.Inode) error {
	dev, ok := child.(*deviceInode)
	if !ok {
		return linuxerr.EPERM
	}
	if err := r.OrderedChildren.Unlink(ctx, name, child); err != nil {
		return err
	}
	dev.DecRef(ctx) // the entry's reference
	return nil
}

// RmDir implements kernfs.Inode.RmDir: binderfs has no rmdir.
func (*rootInode) RmDir(context.Context, string, kernfs.Inode) error {
	return linuxerr.EPERM
}

// Rename implements kernfs.Inode.Rename (binderfs_rename).
func (r *rootInode) Rename(ctx context.Context, oldname, newname string, child, dstDir kernfs.Inode) error {
	if oldname == controlName || newname == controlName {
		return linuxerr.EPERM
	}
	if _, ok := child.(*deviceInode); ok && dstDir == kernfs.Inode(r) {
		// simple_rename replaces the target.
		if old, err := r.OrderedChildren.Lookup(ctx, newname); err == nil {
			old.DecRef(ctx) // Lookup's reference
			if oldDev, ok := old.(*deviceInode); ok {
				if err := r.OrderedChildren.RemoveStatic(ctx, newname); err != nil {
					return err
				}
				defer oldDev.DecRef(ctx) // the entry's reference
			}
		}
	}
	return r.OrderedChildren.Rename(ctx, oldname, newname, child, dstDir)
}

// DecRef implements kernfs.Inode.DecRef.
func (r *rootInode) DecRef(ctx context.Context) {
	r.rootInodeRefs.DecRef(func() { r.destroy(ctx) })
}

// destroy runs when the mount is gone: the devices still listed are removed
// and the minor of binder-control is released.
func (r *rootInode) destroy(ctx context.Context) {
	var devs []*deviceInode
	r.OrderedChildren.ForEachChild(func(_ string, child kernfs.Inode) {
		if dev, ok := child.(*deviceInode); ok {
			devs = append(devs, dev)
		}
	})
	r.OrderedChildren.Destroy(ctx)
	for _, dev := range devs {
		dev.DecRef(ctx)
	}
	if r.features != nil {
		r.features.DecRef(ctx)
	}
	if r.control != nil {
		ft := r.fs.ft
		ft.mu.Lock()
		ft.freeMinorLocked(r.control.minor)
		ft.mu.Unlock()
	}
}
