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

package loop

import (
	"io"
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// Source is a loop device held open by a filesystem mounted from it: it reads
// the device and, until Release, keeps it from being unbound or removed (an
// LOOP_CLR_FD is deferred to the release, as in Linux, where the mount holds
// the block device open).
type Source struct {
	dev *Device
	b   *binding
	ctx context.Context // for the DecRef of an autocleared backing file
}

// OpenSource resolves source, the first argument of mount(2), for the calling
// task, and opens the loop device it names. It fails like Linux's
// mount_bdev() does: ENOENT (and the other path errors) if the path does not
// resolve, ENOTBLK if it is not a block special file, ENXIO if no driver is
// behind its number and EINVAL if the driver is not the loop driver (the
// Sentry has no other block devices).
func OpenSource(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string) (*Source, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil || source == "" {
		return nil, linuxerr.ENOENT
	}
	root := t.FSContext().RootDirectory()
	defer root.DecRef(ctx)
	start := root
	if !strings.HasPrefix(source, "/") {
		start = t.FSContext().WorkingDirectory()
		defer start.DecRef(ctx)
	}
	stat, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:               root,
		Start:              start,
		Path:               fspath.Parse(source),
		FollowFinalSymlink: true,
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE | linux.STATX_MODE})
	if err != nil {
		return nil, err
	}
	if linux.FileMode(stat.Mode).FileType() != linux.ModeBlockDevice {
		return nil, linuxerr.ENOTBLK
	}
	if stat.RdevMajor != Major {
		if vfsObj.IsDeviceRegistered(vfs.BlockDevice, stat.RdevMajor, stat.RdevMinor) {
			return nil, linuxerr.EINVAL
		}
		return nil, linuxerr.ENXIO
	}
	reg := registryFor(vfsObj)
	if reg == nil {
		return nil, linuxerr.ENXIO
	}
	d, err := reg.getOrProbe(ctx, stat.RdevMinor)
	if err != nil {
		return nil, err
	}
	d.hold()
	return &Source{dev: d, b: d.binding(), ctx: kernel.KernelFromContext(ctx).SupervisorContext()}, nil
}

// ReadAt implements io.ReaderAt. An unbound device is empty.
func (s *Source) ReadAt(p []byte, off int64) (int, error) {
	if s.b == nil {
		return 0, io.EOF
	}
	return s.b.readAt(p, off)
}

// Size returns the size of the device in bytes.
func (s *Source) Size() int64 {
	if s.b == nil {
		return 0
	}
	return int64(s.b.size)
}

// Release drops the hold on the device.
func (s *Source) Release() {
	s.dev.drop(s.ctx)
}
