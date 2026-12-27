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

// pinInode is a pinned map or program (bpf_map_iops, bpf_prog_iops). It
// holds a reference on its object, which goes with the last reference on the
// inode, so an unlinked pin whose dentry is still in use keeps the object.
type pinInode struct {
	inodeRefs
	implStatFS
	kernfs.InodeAlwaysValid
	kernfs.InodeAttrs
	kernfs.InodeNotAnonymous
	kernfs.InodeNotDirectory
	kernfs.InodeNotSymlink
	kernfs.InodeWatches
	kernfs.InodeFSOwned

	obj Pinned
}

var _ kernfs.Inode = (*pinInode)(nil)

// Keep implements kernfs.Inode.Keep: the entries of a directory live in the tree
// until they are unlinked.
func (*pinInode) Keep() bool {
	return true
}

// newPin returns a pin of obj with one reference (the directory entry's). It
// is owned by the creator, mode as given (bpf_obj_do_pin).
func (d *dirInode) newPin(ctx context.Context, creds *auth.Credentials, mode linux.FileMode, obj Pinned) *pinInode {
	uid, gid, mode := d.ownerFor(creds, linux.ModeRegular|(mode&07777))
	pin := &pinInode{obj: obj}
	pin.InodeAttrs.InitWithIDs(ctx, uid, gid, linux.UNNAMED_MAJOR, d.fs.devMinor, d.fs.nextIno.Add(1), mode)
	pin.InitRefs()
	return pin
}

// Open implements kernfs.Inode.Open: bpffs_obj_open fails with EIO.
func (*pinInode) Open(context.Context, *vfs.ResolvingPath, *kernfs.Dentry, vfs.OpenOptions) (*vfs.FileDescription, error) {
	return nil, linuxerr.EIO
}

// DecRef implements kernfs.Inode.DecRef.
func (p *pinInode) DecRef(ctx context.Context) {
	p.inodeRefs.DecRef(func() { p.destroy(ctx) })
}

// destroy drops the reference on the object (bpf_destroy_inode).
func (p *pinInode) destroy(ctx context.Context) {
	switch {
	case p.obj.Map != nil:
		p.obj.Map.DecRef(ctx)
	case p.obj.Prog != nil:
		p.obj.Prog.DecRef()
	}
}
