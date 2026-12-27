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

// Package ext implements a read-only ext2/ext3/ext4 filesystem on a block
// device (ADR 0078). It is the driver upstream gVisor removed in 24487496a3,
// ported to the current VFS and hardened: every offset, count and number read
// from the image is untrusted and is bounded before use.
//
// It follows Linux 6.8: fs/ext4/super.c (ext4_fill_super: the feature and
// geometry checks), fs/ext4/inode.c (ext4_iget, ext4_ind_map_blocks),
// fs/ext4/extents.c (ext4_find_extent), fs/ext4/dir.c
// (__ext4_check_dir_entry) and fs/ext4/namei.c (ext4_lookup), for the part a
// read-only mount needs.
//
// The source of a mount(2) is a block special file that resolves to a loop
// device of this Sentry (see pkg/sentry/devices/loop).
//
// Lock order:
//
//	dentry.dirMu
//	  filesystem.mu
//	    inode.pagesMu
package ext

import (
	"io"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/devices/loop"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/ext/disklayout"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// Filesystem type names. The driver reads all three: ext4 images without
// extents and ext2/3 images with them both work.
const (
	Name4 = "ext4"
	Name3 = "ext3"
	Name2 = "ext2"
)

// Incompatible features this driver implements (everything else is refused,
// as Linux refuses unknown incompatible features): filetype, extents, 64bit,
// flex_bg (which only moves bitmaps and tables, whose block numbers we read
// from the descriptors), csum_seed and large_dir. Journal recovery
// (needs_recovery) is not implemented, so a dirty journal is refused.
const supportedIncompat = disklayout.SbDirentFileType | disklayout.SbExtents | 0x80 /* 64bit */ |
	disklayout.SbFlexBg | 0x2000 /* csum_seed */ | disklayout.SbLargeDir

// Read-only compatible features that change how data is found; an image
// with them is refused. All the others (huge_file, dir_nlink, extra_isize,
// uninit_bg, metadata_csum, quota, shared_blocks, ...) do not affect reading.
const unsupportedRoCompat = disklayout.SbBigalloc

// FilesystemType implements vfs.FilesystemType.
//
// +stateify savable
type FilesystemType struct {
	name string
}

// Register registers ext2, ext3 and ext4 with vfsObj.
func Register(vfsObj *vfs.VirtualFilesystem) {
	for _, n := range []string{Name2, Name3, Name4} {
		vfsObj.MustRegisterFilesystemType(n, FilesystemType{name: n}, &vfs.RegisterFilesystemTypeOptions{
			AllowUserMount: true,
			AllowUserList:  true,
		})
	}
}

// InternalData may be passed as vfs.GetFilesystemOptions.InternalData to read
// the image from Dev instead of from the loop device named by the source (for
// tests).
type InternalData struct {
	Dev io.ReaderAt
	// Size is the size of Dev in bytes, or 0 if unknown.
	Size int64
}

// Name implements vfs.FilesystemType.Name.
func (fsType FilesystemType) Name() string {
	if fsType.name == "" {
		return Name4
	}
	return fsType.name
}

// Release implements vfs.FilesystemType.Release.
func (FilesystemType) Release(ctx context.Context) {}

// GetFilesystem implements vfs.FilesystemType.GetFilesystem.
func (fsType FilesystemType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	var (
		dev     io.ReaderAt
		devSize int64
		release func()
	)
	switch data := opts.InternalData.(type) {
	case nil:
		// ext4 is not FS_USERNS_MOUNT: fs/super.c mount_capable() asks for
		// CAP_SYS_ADMIN in the initial user namespace, before the source is read.
		if !creds.HasRootCapability(linux.CAP_SYS_ADMIN) {
			return nil, nil, linuxerr.EPERM
		}
		src, err := loop.OpenSource(ctx, vfsObj, creds, source)
		if err != nil {
			return nil, nil, err
		}
		// Linux: a read-write mount of a read-only block device fails to open it.
		if !opts.ReadOnly {
			src.Release()
			return nil, nil, linuxerr.EACCES
		}
		dev, devSize, release = src, src.Size(), src.Release
	case InternalData:
		dev, devSize, release = data.Dev, data.Size, func() {}
	default:
		ctx.Warningf("ext.FilesystemType.GetFilesystem: GetFilesystemOptions.InternalData has type %T, wanted ext.InternalData", opts.InternalData)
		return nil, nil, linuxerr.EINVAL
	}

	sb, bgs, err := readSuperBlockAndGroups(dev, devSize)
	if err != nil {
		release()
		return nil, nil, err
	}
	memoryFile := pgalloc.MemoryFileFromContext(ctx)
	if memoryFile == nil {
		release()
		ctx.Warningf("ext.FilesystemType.GetFilesystem: CtxMemoryFile is nil")
		return nil, nil, linuxerr.EINVAL
	}
	devMinor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		release()
		return nil, nil, err
	}

	fs := newFilesystem(dev, release, memoryFile, devMinor, sb, bgs)
	fs.vfsfs.Init(vfsObj, &fsType, fs)

	rootInode, err := fs.getInode(disklayout.RootDirInode)
	if err != nil || !rootInode.isDir() {
		fs.vfsfs.DecRef(ctx) // Release frees the rest.
		if err == nil {
			ctx.Warningf("ext: the root inode is not a directory")
			err = linuxerr.EINVAL
		}
		return nil, nil, err
	}
	fs.root = fs.newRootDentry(rootInode)
	return &fs.vfsfs, &fs.root.vfsd, nil
}

// readFull reads len(p) bytes at off from dev; a short read is an error.
func readFull(dev io.ReaderAt, p []byte, off int64) error {
	n, err := dev.ReadAt(p, off)
	if n == len(p) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = linuxerr.EIO
	}
	return err
}

// readSuperBlockAndGroups reads, validates and returns the superblock and the
// block group descriptor table. devSize is the size of dev in bytes (0 if
// unknown).
func readSuperBlockAndGroups(dev io.ReaderAt, devSize int64) (disklayout.SuperBlock, []disklayout.BlockGroup, error) {
	// Reading the superblock beyond the end of the device (an unbound loop
	// device is empty) is EIO in Linux.
	buf := make([]byte, disklayout.SbOffset)
	if err := readFull(dev, buf, disklayout.SbOffset); err != nil {
		return nil, nil, linuxerr.EIO
	}
	sb, err := parseSuperBlock(buf)
	if err != nil {
		return nil, nil, err
	}
	if err := validateSuperBlock(sb, devSize); err != nil {
		return nil, nil, err
	}
	bgs, err := readBlockGroups(dev, sb)
	if err != nil {
		return nil, nil, err
	}
	return sb, bgs, nil
}

// parseSuperBlock decodes the 1024 bytes of the superblock. There are three
// layouts: revision 0, revision 1 with 32-bit counts and revision 1 with the
// 64bit feature.
func parseSuperBlock(buf []byte) (disklayout.SuperBlock, error) {
	old := &disklayout.SuperBlockOld{}
	old.UnmarshalBytes(buf)
	if old.Magic() != linux.EXT_SUPER_MAGIC {
		return nil, linuxerr.EINVAL
	}
	// Only block sizes up to the page size, as on x86 Linux (and keeps
	// BlockSize() from overflowing).
	if old.LogBlockSize > 2 {
		return nil, linuxerr.EINVAL
	}
	if old.Revision() == disklayout.OldRev {
		return old, nil
	}
	sb32 := &disklayout.SuperBlock32Bit{}
	sb32.UnmarshalBytes(buf)
	if sb32.FeatureIncompat&0x80 == 0 {
		return sb32, nil
	}
	sb64 := &disklayout.SuperBlock64Bit{}
	sb64.UnmarshalBytes(buf)
	return sb64, nil
}

// validateSuperBlock checks the superblock for features this driver does not
// implement and for values it could not use safely. It follows
// fs/ext4/super.c:ext4_fill_super()'s checks that matter for reading.
func validateSuperBlock(sb disklayout.SuperBlock, devSize int64) error {
	_, incompat, roCompat := sb.FeaturesRaw()
	if incompat&^supportedIncompat != 0 {
		return linuxerr.EINVAL
	}
	if roCompat&unsupportedRoCompat != 0 {
		return linuxerr.EINVAL
	}
	bs := sb.BlockSize()
	blocks := sb.BlocksCount()
	if blocks == 0 || blocks > uint64(1)<<48 {
		return linuxerr.EINVAL
	}
	// Linux: "bad geometry: block count exceeds size of device".
	if devSize > 0 && blocks > uint64(devSize)/bs {
		return linuxerr.EINVAL
	}
	if uint64(sb.FirstDataBlock()) >= blocks {
		return linuxerr.EINVAL
	}
	bpg, ipg := uint64(sb.BlocksPerGroup()), uint64(sb.InodesPerGroup())
	if bpg == 0 || bpg > 8*bs || ipg == 0 || ipg > 8*bs {
		return linuxerr.EINVAL
	}
	isz := uint64(sb.InodeSize())
	if isz < disklayout.OldInodeSize || isz > bs || isz&(isz-1) != 0 {
		return linuxerr.EINVAL
	}
	groups := (blocks - uint64(sb.FirstDataBlock()) + bpg - 1) / bpg
	if groups > maxGroups || uint64(sb.InodesCount()) != groups*ipg {
		return linuxerr.EINVAL
	}
	dsz := uint64(sb.BgDescSize())
	if incompat&0x80 != 0 {
		if dsz < 64 || dsz > bs || dsz&(dsz-1) != 0 {
			return linuxerr.EINVAL
		}
	} else if dsz != 32 {
		return linuxerr.EINVAL
	}
	// The descriptor table must fit in the filesystem.
	gdtBlocks := (groups*dsz + bs - 1) / bs
	if uint64(sb.FirstDataBlock())+1+gdtBlocks > blocks {
		return linuxerr.EINVAL
	}
	return nil
}

// maxGroups bounds the memory spent on the descriptor table (64 bytes per
// group: 4 MiB); it allows filesystems of 8 TiB.
const maxGroups = 1 << 16

// readBlockGroups reads the block group descriptor table from block group 0.
// validateSuperBlock has checked that it fits.
func readBlockGroups(dev io.ReaderAt, sb disklayout.SuperBlock) ([]disklayout.BlockGroup, error) {
	groups := (sb.BlocksCount() - uint64(sb.FirstDataBlock()) + uint64(sb.BlocksPerGroup()) - 1) / uint64(sb.BlocksPerGroup())
	dsz := uint64(sb.BgDescSize())
	_, incompat, _ := sb.FeaturesRaw()
	raw := make([]byte, groups*dsz)
	if err := readFull(dev, raw, int64(uint64(sb.FirstDataBlock()+1)*sb.BlockSize())); err != nil {
		return nil, linuxerr.EIO
	}
	bgs := make([]disklayout.BlockGroup, groups)
	for i := range bgs {
		var bg disklayout.BlockGroup
		if incompat&0x80 != 0 {
			bg = &disklayout.BlockGroup64Bit{}
		} else {
			bg = &disklayout.BlockGroup32Bit{}
		}
		bg.UnmarshalBytes(raw[uint64(i)*dsz:])
		bgs[i] = bg
	}
	return bgs, nil
}

// newFilesystem returns a filesystem for a validated superblock.
func newFilesystem(dev io.ReaderAt, release func(), memoryFile *pgalloc.MemoryFile, devMinor uint32, sb disklayout.SuperBlock, bgs []disklayout.BlockGroup) *filesystem {
	_, incompat, roCompat := sb.FeaturesRaw()
	return &filesystem{
		dev:            dev,
		release:        release,
		memoryFile:     memoryFile,
		devMinor:       devMinor,
		sb:             sb,
		bgs:            bgs,
		blockSize:      sb.BlockSize(),
		blocks:         sb.BlocksCount(),
		direntFileType: incompat&disklayout.SbDirentFileType != 0,
		hugeFile:       roCompat&disklayout.SbHugeFile != 0,
		inodes:         make(map[uint32]*inode),
	}
}
