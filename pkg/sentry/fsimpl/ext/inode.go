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
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/ext/disklayout"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// maxSymlinkLen is the longest symlink target we read (PATH_MAX).
const maxSymlinkLen = 4096

// inode is an ext inode. It is immutable after creation, except for the page
// cache.
type inode struct {
	// An ext file is read-only and has no mappings to invalidate.
	memmap.MappableNoTrackMappings
	memmap.MappableNoHugepages

	fs  *filesystem
	ino uint32

	mode                 linux.FileMode
	uid                  auth.KUID
	gid                  auth.KGID
	nlink                uint32
	size                 uint64
	blocks               uint64 // 512-byte units
	atime, ctime, mtime  linux.StatxTimestamp
	rdevMajor, rdevMinor uint32
	flags                disklayout.InodeFlags

	// data maps the file blocks of regular files, directories and slow
	// symlinks. Nil for the other types.
	data *fileData

	// fastLink is the target of a fast symlink (stored in the inode).
	fastLink []byte

	locks    vfs.FileLocks
	watches  vfs.Watches
	landlock vfs.LandlockFileSlot

	// pagesMu protects pages, the page cache of the file (see Translate).
	pagesMu sync.Mutex
	pages   map[uint64]memmap.FileRange
}

func (in *inode) isDir() bool     { return in.mode.FileType() == linux.ModeDirectory }
func (in *inode) isRegular() bool { return in.mode.FileType() == linux.ModeRegular }
func (in *inode) isSymlink() bool { return in.mode.FileType() == linux.ModeSymlink }

// readInode reads inode ino from the inode table. Like Linux's
// ext4_iget(), it refuses numbers out of range and deleted inodes; checksums
// are not verified.
func (fs *filesystem) readInode(ino uint32) (*inode, error) {
	ipg := fs.sb.InodesPerGroup()
	if ino == 0 || ino > fs.sb.InodesCount() {
		return nil, linuxerr.EIO
	}
	bg := fs.bgs[(ino-1)/ipg] // validateSuperBlock: InodesCount == groups * ipg.
	isz := uint64(fs.sb.InodeSize())
	table := bg.InodeTable()
	tableBlocks := (uint64(ipg)*isz + fs.blockSize - 1) / fs.blockSize
	if table == 0 || table+tableBlocks > fs.blocks {
		return nil, linuxerr.EIO
	}
	buf := make([]byte, isz)
	if err := fs.readAt(buf, table*fs.blockSize+uint64((ino-1)%ipg)*isz); err != nil {
		return nil, err
	}
	var di disklayout.Inode
	if isz == disklayout.OldInodeSize {
		di = &disklayout.InodeOld{}
	} else {
		in := &disklayout.InodeNew{}
		in.UnmarshalBytes(buf)
		if uint64(in.ExtraInodeSize) > isz-disklayout.OldInodeSize {
			return nil, linuxerr.EIO
		}
		di = in
	}
	di.UnmarshalBytes(buf)

	mode := di.Mode()
	if mode.FileType() == 0 || di.LinksCount() == 0 {
		return nil, linuxerr.EIO // a deleted or never-used inode
	}
	in := &inode{
		fs:     fs,
		ino:    ino,
		mode:   mode,
		uid:    di.UID(),
		gid:    di.GID(),
		nlink:  uint32(di.LinksCount()),
		size:   di.Size(),
		blocks: di.BlocksCount(fs.hugeFile),
		atime:  di.AccessTime().StatxTimestamp(),
		ctime:  di.ChangeTime().StatxTimestamp(),
		mtime:  di.ModificationTime().StatxTimestamp(),
		flags:  di.Flags(),
	}
	if fs.hugeFile && in.flags.HugeFile {
		in.blocks *= fs.blockSize / 512
	}
	if in.size > 1<<62 {
		return nil, linuxerr.EIO
	}
	iblock := di.Data()
	switch mode.FileType() {
	case linux.ModeRegular, linux.ModeDirectory:
		if in.flags.Inline {
			return nil, linuxerr.EOPNOTSUPP // inline_data is refused at mount; the flag is checked too.
		}
		in.data = newFileData(fs, in.size, in.flags.Extents, iblock)
	case linux.ModeSymlink:
		if in.size == 0 || in.size > maxSymlinkLen {
			return nil, linuxerr.EIO
		}
		sectorsPerBlock := fs.blockSize / 512
		eaBlocks := uint64(0)
		if di.FileACL() != 0 {
			eaBlocks = sectorsPerBlock
		}
		if in.size < uint64(len(iblock)) && in.blocks == eaBlocks {
			in.fastLink = append([]byte(nil), iblock[:in.size]...)
		} else {
			in.data = newFileData(fs, in.size, in.flags.Extents, iblock)
		}
	case linux.ModeCharacterDevice, linux.ModeBlockDevice:
		in.rdevMajor, in.rdevMinor = decodeDev(iblock)
	}
	return in, nil
}

// decodeDev decodes the device number stored in i_block (fs/ext4/inode.c:
// old_decode_dev() and new_decode_dev()).
func decodeDev(iblock []byte) (major, minor uint32) {
	old := uint32(iblock[0]) | uint32(iblock[1])<<8 | uint32(iblock[2])<<16 | uint32(iblock[3])<<24
	if old != 0 {
		return (old >> 8) & 0xff, old & 0xff
	}
	dev := uint32(iblock[4]) | uint32(iblock[5])<<8 | uint32(iblock[6])<<16 | uint32(iblock[7])<<24
	return (dev & 0xfff00) >> 8, (dev & 0xff) | ((dev >> 12) & 0xfff00)
}

// readlink returns the target of the symlink.
func (in *inode) readlink() (string, error) {
	if in.fastLink != nil {
		return string(in.fastLink), nil
	}
	buf := make([]byte, in.size)
	if n, err := in.data.ReadAt(buf, 0); uint64(n) < in.size {
		if err == nil {
			err = linuxerr.EIO
		}
		return "", err
	}
	return string(buf), nil
}

func (in *inode) checkPermissions(creds *auth.Credentials, ats vfs.AccessTypes) error {
	return vfs.GenericCheckPermissions(creds, ats, in.mode, nil, in.uid, in.gid)
}

func (in *inode) statTo(stat *linux.Statx) {
	stat.Mask = linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_NLINK |
		linux.STATX_UID | linux.STATX_GID | linux.STATX_INO | linux.STATX_SIZE |
		linux.STATX_BLOCKS | linux.STATX_ATIME | linux.STATX_CTIME | linux.STATX_MTIME
	stat.Blksize = uint32(in.fs.blockSize)
	stat.Mode = uint16(in.mode)
	stat.Nlink = in.nlink
	stat.UID = uint32(in.uid)
	stat.GID = uint32(in.gid)
	stat.Ino = uint64(in.ino)
	stat.Size = in.size
	stat.Blocks = in.blocks
	stat.Atime = in.atime
	stat.Ctime = in.ctime
	stat.Mtime = in.mtime
	stat.RdevMajor, stat.RdevMinor = in.rdevMajor, in.rdevMinor
	stat.DevMajor = linux.UNNAMED_MAJOR
	stat.DevMinor = in.fs.devMinor
}

// xattrs: ext_attr images carry SELinux labels (security.selinux) in the
// inode body or in an xattr block. SELinux is off in the Sentry, so none is
// exposed: getxattr fails with ENODATA for every name and listxattr is empty.
// Reading them would only matter for a guest that looks at labels it cannot
// enforce.
func (in *inode) listXattr(creds *auth.Credentials) ([]string, error) {
	return nil, nil
}

func (in *inode) getXattr(creds *auth.Credentials, name string) (string, error) {
	return "", linuxerr.ENODATA
}
