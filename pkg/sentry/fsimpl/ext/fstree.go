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
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// The dentry tree never changes once built, so these are the generic
// genericfstree implementations without the parts that move dentries.

// genericIsDescendant returns true if d is a descendant of vfsroot or the
// same dentry.
func genericIsDescendant(fs *filesystem, vfsroot *vfs.Dentry, d *dentry) bool {
	for d != nil && &d.vfsd != vfsroot {
		d = d.parent
	}
	return d != nil
}

// genericWalkAncestors calls visit on d and then on each of d's ancestors, up
// to the root of fs, and stops early if visit returns false.
func genericWalkAncestors(fs *filesystem, d *dentry, visit func(*vfs.Dentry) bool) {
	for ; d != nil; d = d.parent {
		if !visit(&d.vfsd) {
			return
		}
	}
}

// genericPrependPath is a generic implementation of
// FilesystemImpl.PrependPath().
func genericPrependPath(fs *filesystem, vfsroot vfs.VirtualDentry, mnt *vfs.Mount, d *dentry, b *fspath.Builder) error {
	for {
		if mnt == vfsroot.Mount() && &d.vfsd == vfsroot.Dentry() {
			return vfs.PrependPathAtVFSRootError{}
		}
		if mnt != nil && &d.vfsd == mnt.Root() {
			return nil
		}
		if d.parent == nil {
			return vfs.PrependPathAtNonMountRootError{}
		}
		b.PrependComponent(d.name)
		d = d.parent
	}
}
