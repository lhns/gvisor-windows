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
	"encoding/binary"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/ext/disklayout"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// maxDirSize bounds the directories we scan; a larger one is corrupt or
// hostile (a 16 MiB directory holds over a million entries).
const maxDirSize = 16 << 20

// direntInfo is one valid directory entry.
type direntInfo struct {
	ino  uint32
	name []byte // aliases the block buffer
	typ  linux.FileMode
	// off is the position of the entry in the directory, next that of the
	// following one.
	off, next uint64
}

// scanDir calls fn for the valid entries of the directory that start at or
// after offset start, in order, until fn returns false. The directory is
// read as a linear list of entries in each block: htree directories keep
// that layout and only add an index (in blocks of entries with inode 0 and in
// the padding of "..") that is skipped, so a lookup is a scan, as for a
// directory without dir_index.
//
// Every record is validated as in fs/ext4/dir.c:__ext4_check_dir_entry();
// a corrupt one fails the scan with EIO.
func (in *inode) scanDir(start uint64, fn func(d *direntInfo) bool) error {
	if in.size > maxDirSize {
		return linuxerr.EIO
	}
	bs := in.fs.blockSize
	buf := make([]byte, bs)
	maxIno := in.fs.sb.InodesCount()
	for blockStart := start &^ (bs - 1); blockStart < in.size; blockStart += bs {
		n := min(bs, in.size-blockStart)
		if n < 12 {
			return linuxerr.EIO
		}
		if got, err := in.data.ReadAt(buf[:n], int64(blockStart)); uint64(got) < n {
			if err == nil {
				err = linuxerr.EIO
			}
			return err
		}
		for p := uint64(0); p < n; {
			if p+8 > n {
				return linuxerr.EIO
			}
			ino := binary.LittleEndian.Uint32(buf[p:])
			recLen := uint64(binary.LittleEndian.Uint16(buf[p+4:]))
			nameLen := uint64(buf[p+6])
			if recLen < 12 || recLen%4 != 0 || p+recLen > n || nameLen+8 > recLen || ino > maxIno {
				return linuxerr.EIO
			}
			if ino != 0 && blockStart+p >= start {
				d := direntInfo{
					ino:  ino,
					name: buf[p+8 : p+8+nameLen],
					off:  blockStart + p,
					next: blockStart + p + recLen,
				}
				if in.fs.direntFileType {
					d.typ = direntFileMode(buf[p+7])
				}
				if nameLen > 0 && !fn(&d) {
					return nil
				}
			}
			p += recLen
		}
	}
	return nil
}

// direntFileMode converts the file type of an entry; 0 if unknown.
func direntFileMode(t uint8) linux.FileMode {
	var d disklayout.DirentNew
	d.FileTypeRaw = t
	mode, _ := d.FileType()
	return mode
}

// lookup returns the inode number of the entry called name.
func (in *inode) lookup(name string) (uint32, error) {
	var ino uint32
	err := in.scanDir(0, func(d *direntInfo) bool {
		if string(d.name) == name {
			ino = d.ino
			return false
		}
		return true
	})
	if err != nil {
		return 0, err
	}
	if ino == 0 {
		return 0, linuxerr.ENOENT
	}
	return ino, nil
}

// directoryFD implements vfs.FileDescriptionImpl for directories.
type directoryFD struct {
	fileDescription
	vfs.DirectoryFileDescriptionDefaultImpl

	// mu protects off, the offset of the next entry to return.
	mu  sync.Mutex
	off uint64
}

// IterDirents implements vfs.FileDescriptionImpl.IterDirents.
func (fd *directoryFD) IterDirents(ctx context.Context, cb vfs.IterDirentsCallback) error {
	in := fd.inode()
	fd.mu.Lock()
	defer fd.mu.Unlock()
	var cbErr error
	err := in.scanDir(fd.off, func(d *direntInfo) bool {
		typ := d.typ
		if typ == 0 {
			// Without the filetype feature the inode has to be read.
			child, err := in.fs.getInode(d.ino)
			if err != nil {
				cbErr = err
				return false
			}
			typ = child.mode.FileType()
		}
		if cbErr = cb.Handle(vfs.Dirent{
			Name:    string(d.name),
			Type:    uint8(typ.FileType() >> 12), // S_IFMT>>12 is DT_*
			Ino:     uint64(d.ino),
			NextOff: int64(d.next),
		}); cbErr != nil {
			return false
		}
		fd.off = d.next
		return true
	})
	if cbErr != nil {
		return cbErr
	}
	if err == nil && fd.off < in.size {
		fd.off = in.size // past the last entry
	}
	return err
}

// Seek implements vfs.FileDescriptionImpl.Seek. Offsets are byte positions in
// the directory; reading resumes at the first entry at or after one.
func (fd *directoryFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	switch whence {
	case linux.SEEK_SET:
	case linux.SEEK_CUR:
		offset += int64(fd.off)
	default:
		return 0, linuxerr.EINVAL
	}
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	fd.off = uint64(offset)
	return offset, nil
}
