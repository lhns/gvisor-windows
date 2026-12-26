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

// Package binderfs implements binderfs, the filesystem that holds the binder
// devices of one mount (ADR 0077).
//
// Ported from Linux drivers/android/binder/rust_binderfs.c (mainline
// a79543c1); see also drivers/android/binderfs.c (v7.0). Each mount is its own
// instance with its own devices. Minor numbers come from one allocator per
// FilesystemType (the kernel's global binderfs_minors).
//
// Binderfs state is not checkpointable: nothing here is saved.
package binderfs

import (
	"math/bits"
	"strconv"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/devices/binder"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

const (
	// Name is the user-visible filesystem name.
	Name = "binder"

	// maxMinor is BINDERFS_MAX_MINOR (1U << MINORBITS).
	maxMinor = 1 << 20
	// maxMinorCapped keeps the last minors for the initial IPC namespace.
	maxMinorCapped = maxMinor - 4

	// rootIno and controlIno are the fixed inode numbers of the root and of
	// binder-control; device inodes are minor+inoOffset.
	rootIno    = 1
	controlIno = 2
	inoOffset  = 3

	controlName = "binder-control"
)

// defaultDevices are the devices of every new mount (the C driver's default
// "binder,hwbinder,vndbinder").
var defaultDevices = []string{"binder", "hwbinder", "vndbinder"}

// FilesystemType implements vfs.FilesystemType.
type FilesystemType struct {
	mu sync.Mutex

	// major is the char device major of all binderfs devices, allocated on the
	// first mount.
	//
	// +checklocks:mu
	major     uint32
	haveMajor bool

	// minors is the used-minors bitmap (the kernel's binderfs_minors IDA);
	// lowMinor is a hint below which every minor is used.
	//
	// +checklocks:mu
	minors []uint64
	// +checklocks:mu
	lowMinor uint32
}

// Name implements vfs.FilesystemType.Name.
func (*FilesystemType) Name() string {
	return Name
}

// Release implements vfs.FilesystemType.Release.
func (*FilesystemType) Release(context.Context) {}

// allocMinorLocked returns the lowest free minor below limit (ida_alloc_max
// with limit-1), or ENOSPC.
//
// +checklocks:ft.mu
func (ft *FilesystemType) allocMinorLocked(limit uint32) (uint32, error) {
	for m := ft.lowMinor; m < limit; {
		w := m / 64
		if int(w) >= len(ft.minors) {
			ft.minors = append(ft.minors, make([]uint64, int(w)+1-len(ft.minors))...)
		}
		if free := ^ft.minors[w] >> (m % 64); free != 0 {
			m += uint32(bits.TrailingZeros64(free))
			if m >= limit {
				break
			}
			ft.minors[m/64] |= 1 << (m % 64)
			ft.lowMinor = m + 1
			return m, nil
		}
		m = (w + 1) * 64
	}
	return 0, linuxerr.ENOSPC
}

// freeMinorLocked releases minor.
//
// +checklocks:ft.mu
func (ft *FilesystemType) freeMinorLocked(minor uint32) {
	ft.minors[minor/64] &^= 1 << (minor % 64)
	if minor < ft.lowMinor {
		ft.lowMinor = minor
	}
}

// filesystem implements vfs.FilesystemImpl.
type filesystem struct {
	kernfs.Filesystem

	ft       *FilesystemType
	devMinor uint32
	major    uint32
	root     *rootInode

	// rootUID and rootGID own the devices: root of the mounter's user
	// namespace, or global root if that is not mapped.
	rootUID auth.KUID
	rootGID auth.KGID

	// maxDevices is the max= mount option; minorLimit is the minor range of
	// this mount (smaller outside the initial IPC namespace).
	maxDevices  uint32
	minorLimit  uint32
	statsGlobal bool

	// deviceCount is the number of devices of this mount, guarded by ft.mu.
	//
	// +checklocks:ft.mu
	deviceCount uint32

	// nextIno numbers the inodes that are not devices (iunique).
	nextIno atomicbitops.Uint64
}

// GetFilesystem implements vfs.FilesystemType.GetFilesystem.
func (ft *FilesystemType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	k := kernel.KernelFromContext(ctx)
	maxDevices := uint32(maxMinor)
	statsGlobal := false
	for _, kv := range vfs.GenericParseMountOptionsOrdered(opts.Data) {
		switch kv.Key {
		case "max":
			n, err := strconv.ParseUint(kv.Value, 0, 32)
			if err != nil || n > maxMinor {
				ctx.Warningf("binderfs: bad value for max: %q", kv.Value)
				return nil, nil, linuxerr.EINVAL
			}
			maxDevices = uint32(n)
		case "stats":
			if kv.Value != "global" {
				ctx.Warningf("binderfs: bad value for stats: %q", kv.Value)
				return nil, nil, linuxerr.EINVAL
			}
			// Only checked and shown: binder_logs is not implemented.
			if !creds.HasCapabilityIn(linux.CAP_SYS_ADMIN, k.RootUserNamespace()) {
				return nil, nil, linuxerr.EPERM
			}
			statsGlobal = true
		default:
			ctx.Warningf("binderfs: unknown option %q", kv.Key)
			return nil, nil, linuxerr.EINVAL
		}
	}

	ft.mu.Lock()
	if !ft.haveMajor {
		major, err := vfsObj.GetDynamicCharDevMajor()
		if err != nil {
			ft.mu.Unlock()
			return nil, nil, err
		}
		ft.major, ft.haveMajor = major, true
	}
	major := ft.major
	ft.mu.Unlock()

	devMinor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		return nil, nil, err
	}

	fs := &filesystem{
		ft:          ft,
		devMinor:    devMinor,
		major:       major,
		maxDevices:  maxDevices,
		statsGlobal: statsGlobal,
		minorLimit:  maxMinorCapped,
		rootUID:     creds.UserNamespace.MapToKUID(auth.RootUID),
		rootGID:     creds.UserNamespace.MapToKGID(auth.RootGID),
	}
	if !fs.rootUID.Ok() {
		fs.rootUID = auth.RootKUID
	}
	if !fs.rootGID.Ok() {
		fs.rootGID = auth.RootKGID
	}
	fs.nextIno.Store(maxMinor + inoOffset)
	// Devices of a mount in a non-initial IPC namespace leave the last minors
	// to the initial one.
	if ipcNS := kernel.IPCNamespaceFromContext(ctx); ipcNS != nil {
		if ipcNS == k.RootIPCNamespace() {
			fs.minorLimit = maxMinor
		}
		ipcNS.DecRef(ctx)
	}
	fs.VFSFilesystem().Init(vfsObj, ft, fs)

	root := &rootInode{fs: fs}
	root.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, devMinor, rootIno, linux.ModeDirectory|0755)
	root.OrderedChildren.Init(kernfs.OrderedChildrenOptions{Writable: true})
	root.InitRefs()
	fs.root = root
	rootD := &kernfs.Dentry{}
	rootD.InitRoot(&fs.Filesystem, root)

	fail := func(err error) (*vfs.Filesystem, *vfs.Dentry, error) {
		rootD.DecRef(ctx)
		fs.VFSFilesystem().DecRef(ctx)
		return nil, nil, err
	}
	if err := root.populate(ctx, creds); err != nil {
		return fail(err)
	}
	for _, name := range defaultDevices {
		if err := fs.createDevice(ctx, name, nil); err != nil {
			return fail(err)
		}
	}
	return fs.VFSFilesystem(), rootD.VFSDentry(), nil
}

// Release implements vfs.FilesystemImpl.Release.
func (fs *filesystem) Release(ctx context.Context) {
	fs.VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(fs.devMinor)
	fs.Filesystem.Release(ctx)
}

// MountOptions implements vfs.FilesystemImpl.MountOptions.
func (fs *filesystem) MountOptions() string {
	opts := "max=" + strconv.FormatUint(uint64(fs.maxDevices), 10)
	if fs.statsGlobal {
		opts += ",stats=global"
	}
	return opts
}

// validName reports whether name can be the name of a new directory entry
// (fs/namei.c:lookup_one_common).
func validName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] == '/' {
			return false
		}
	}
	return true
}

// createDevice adds a device called name to the mount's root
// (binderfs_binder_device_create). copyOut, if not nil, reports the device
// numbers to the caller before the entry is created.
func (fs *filesystem) createDevice(ctx context.Context, name string, copyOut func(major, minor uint32) error) error {
	ft := fs.ft
	ft.mu.Lock()
	fs.deviceCount++
	var minor uint32
	err := error(linuxerr.ENOSPC)
	if fs.deviceCount <= fs.maxDevices {
		minor, err = ft.allocMinorLocked(fs.minorLimit)
	}
	if err != nil {
		fs.deviceCount--
		ft.mu.Unlock()
		return err
	}
	ft.mu.Unlock()

	dev := &deviceInode{fs: fs, minor: minor, bctx: binder.NewContext(name)}
	dev.InodeAttrs.InitWithIDs(ctx, fs.rootUID, fs.rootGID, linux.UNNAMED_MAJOR, fs.devMinor, uint64(minor)+inoOffset, linux.ModeCharacterDevice|0600)
	dev.InitRefs() // owned by the root's entry
	// Dropping the only reference frees the minor and the context.
	fail := func(err error) error {
		dev.DecRef(ctx)
		return err
	}
	if copyOut != nil {
		if err := copyOut(fs.major, minor); err != nil {
			return fail(err)
		}
	}
	if !validName(name) {
		return fail(linuxerr.EACCES)
	}
	if _, err := fs.root.OrderedChildren.Inserter(name, func() kernfs.Inode { return dev }); err != nil {
		return fail(err)
	}
	return nil
}
