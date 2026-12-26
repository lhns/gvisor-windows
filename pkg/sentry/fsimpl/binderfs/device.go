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

// Ported from Linux drivers/android/binder/rust_binderfs.c: binderfs_binder_device_create, binderfs_evict_inode
// (mainline a79543c1).

package binderfs

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/devices/binder"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// deviceInode is a binder device (a char device node). It is referenced by
// its entry in the root and by its dentries, so, as in the kernel, an
// unlinked device lives until its last file is closed (binderfs_evict_inode).
type deviceInode struct {
	deviceInodeRefs
	implStatFS
	kernfs.InodeAlwaysValid
	kernfs.InodeAttrs
	kernfs.InodeNotAnonymous
	kernfs.InodeNotDirectory
	kernfs.InodeNotSymlink
	kernfs.InodeWatches
	kernfs.InodeFSOwned

	fs    *filesystem
	minor uint32
	bctx  *binder.Context
}

var _ kernfs.Inode = (*deviceInode)(nil)

// Open implements kernfs.Inode.Open.
func (d *deviceInode) Open(ctx context.Context, rp *vfs.ResolvingPath, vfsd *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	return d.bctx.NewFD(ctx, rp.Mount(), vfsd.VFSDentry(), opts.Flags)
}

// Keep implements kernfs.Inode.Keep.
func (*deviceInode) Keep() bool {
	return true
}

// Stat implements kernfs.Inode.Stat.
func (d *deviceInode) Stat(ctx context.Context, fs *vfs.Filesystem, opts vfs.StatOptions) (linux.Statx, error) {
	stat, err := d.InodeAttrs.Stat(ctx, fs, opts)
	if err != nil {
		return linux.Statx{}, err
	}
	stat.RdevMajor = d.fs.major
	stat.RdevMinor = d.minor
	return stat, nil
}

// DecRef implements kernfs.Inode.DecRef.
func (d *deviceInode) DecRef(ctx context.Context) {
	d.deviceInodeRefs.DecRef(func() { d.destroy() })
}

// destroy frees the minor and the binder context (binderfs_evict_inode).
func (d *deviceInode) destroy() {
	ft := d.fs.ft
	ft.mu.Lock()
	d.fs.deviceCount--
	ft.freeMinorLocked(d.minor)
	ft.mu.Unlock()
	d.bctx.Deregister()
}
