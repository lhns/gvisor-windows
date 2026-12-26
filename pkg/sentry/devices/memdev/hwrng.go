// Copyright 2020 The gVisor Authors.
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

package memdev

import (
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// hwrngDevMinor is the minor of /dev/hw_random (misc 10:183).
const hwrngDevMinor = 183

// hwrngDevice implements vfs.Device for /dev/hw_random, following Linux
// drivers/char/hw_random/core.c. The Sentry behaves as a machine with a
// working hardware RNG, fed by the Sentry's random source. It is registered
// by major and minor only: like docker, the default /dev has no node for it.
//
// +stateify savable
type hwrngDevice struct{}

// Open implements vfs.Device.Open.
func (hwrngDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &hwrngFD{}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// hwrngFD implements vfs.FileDescriptionImpl for /dev/hw_random.
//
// +stateify savable
type hwrngFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *hwrngFD) Release(context.Context) {}

// Read implements vfs.FileDescriptionImpl.Read.
func (fd *hwrngFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	return dst.CopyOutFrom(ctx, safemem.FromIOReader{rand.Reader})
}

// Write implements vfs.FileDescriptionImpl.Write. The device has no write
// operation, which Linux reports as EINVAL.
func (fd *hwrngFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	return 0, linuxerr.EINVAL
}

// Seek implements vfs.FileDescriptionImpl.Seek (noop_llseek).
func (fd *hwrngFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	return 0, nil
}
