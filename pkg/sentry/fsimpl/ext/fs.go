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
	"io"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/ext/disklayout"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// filesystem implements vfs.FilesystemImpl.
//
// The image is immutable, so inodes and dentries, once read, live until the
// filesystem is released (bounded by the size of the image).
type filesystem struct {
	vfsfs vfs.Filesystem

	// dev is the block device. io.ReaderAt permits concurrent reads.
	dev io.ReaderAt

	// release drops the hold on the loop device. Immutable.
	release func()

	// memoryFile backs the page cache of mmap'ed files. Immutable.
	memoryFile *pgalloc.MemoryFile

	devMinor       uint32
	sb             disklayout.SuperBlock
	bgs            []disklayout.BlockGroup
	blockSize      uint64
	blocks         uint64
	direntFileType bool
	hugeFile       bool

	// root is the root dentry. Immutable after GetFilesystem.
	root *dentry

	// mu protects inodes.
	mu     sync.Mutex
	inodes map[uint32]*inode
}

// Release implements vfs.FilesystemImpl.Release.
func (fs *filesystem) Release(ctx context.Context) {
	fs.mu.Lock()
	for _, in := range fs.inodes {
		in.releasePages()
	}
	fs.inodes = nil
	fs.mu.Unlock()
	fs.release()
	fs.vfsfs.VirtualFilesystem().PutAnonBlockDevMinor(fs.devMinor)
}

// readAt reads len(p) bytes at the absolute byte offset off of the device,
// failing with EIO if that is beyond the filesystem or the device.
func (fs *filesystem) readAt(p []byte, off uint64) error {
	end := off + uint64(len(p))
	if end < off || end > fs.blocks*fs.blockSize {
		return linuxerr.EIO
	}
	return readFull(fs.dev, p, int64(off))
}

// getInode returns the inode with number ino, reading it if needed.
func (fs *filesystem) getInode(ino uint32) (*inode, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if in, ok := fs.inodes[ino]; ok {
		return in, nil
	}
	in, err := fs.readInode(ino)
	if err != nil {
		return nil, err
	}
	fs.inodes[ino] = in
	return in, nil
}

func (fs *filesystem) statFS() linux.Statfs {
	return linux.Statfs{
		Type:            uint64(fs.sb.Magic()),
		BlockSize:       int64(fs.blockSize),
		Blocks:          fs.blocks,
		BlocksFree:      fs.sb.FreeBlocksCount(),
		BlocksAvailable: fs.sb.FreeBlocksCount(),
		Files:           uint64(fs.sb.InodesCount()),
		FilesFree:       uint64(fs.sb.FreeInodesCount()),
		NameLength:      disklayout.MaxFileName,
		FragmentSize:    int64(fs.blockSize),
	}
}
