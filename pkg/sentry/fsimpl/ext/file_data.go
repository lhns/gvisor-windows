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
	"io"
	"sort"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/ext/disklayout"
)

// holeRun is the run length reported for a hole with no end in sight.
const holeRun = uint64(1) << 33

const (
	// maxExtentDepth is the deepest extent tree Linux allows
	// (EXT4_MAX_EXTENT_DEPTH is 5).
	maxExtentDepth = 5

	// numDirectBlks is the number of direct blocks in block map inodes.
	numDirectBlks = 12

	// uninitExtentLen: extent lengths above it mark unwritten extents, which
	// read as zeros.
	uninitExtentLen = 32768
)

// fileData reads the contents of a file whose blocks are located by an
// extent tree (ext4) or by a block map (ext2/3). The old driver had separate
// extentFile and blockMapFile types with a tree held in memory; the tree is
// now walked on demand, and every block number is checked against the
// filesystem.
type fileData struct {
	fs      *filesystem
	size    uint64
	extents bool

	// iblock is the inode's 60 byte i_block: the root of the extent tree or the
	// block map.
	iblock [60]byte
}

var _ io.ReaderAt = (*fileData)(nil)

func newFileData(fs *filesystem, size uint64, extents bool, iblock []byte) *fileData {
	f := &fileData{fs: fs, size: size, extents: extents}
	copy(f.iblock[:], iblock)
	return f
}

// ReadAt implements io.ReaderAt.ReadAt. Holes and unwritten extents read as
// zeros; reading past the size returns io.EOF.
func (f *fileData) ReadAt(dst []byte, off int64) (int, error) {
	if off < 0 {
		return 0, linuxerr.EINVAL
	}
	if len(dst) == 0 {
		return 0, nil
	}
	pos := uint64(off)
	if pos >= f.size {
		return 0, io.EOF
	}
	want := uint64(len(dst))
	if want > f.size-pos {
		want = f.size - pos
	}
	bs := f.fs.blockSize
	var done uint64
	for done < want {
		blk := (pos + done) / bs
		inBlk := (pos + done) % bs
		phys, run, err := f.lookup(blk)
		if err != nil {
			return int(done), err
		}
		n := run*bs - inBlk
		if run > holeRun/2 || n > want-done {
			n = want - done
		}
		chunk := dst[done : done+n]
		if phys == 0 {
			clear(chunk)
		} else if err := f.fs.readAt(chunk, phys*bs+inBlk); err != nil {
			return int(done), err
		}
		done += n
	}
	if done < uint64(len(dst)) {
		return int(done), io.EOF
	}
	return int(done), nil
}

// lookup maps the file block blk. It returns the physical block (0 for a
// hole or an unwritten extent) and the number of following file blocks, the
// first one included, that are contiguous with it (or holes as well).
func (f *fileData) lookup(blk uint64) (phys, run uint64, err error) {
	if f.extents {
		if blk >= 1<<32 {
			return 0, holeRun, nil
		}
		return f.lookupExtent(f.iblock[:], blk, maxExtentDepth, holeRun)
	}
	return f.lookupBlockMap(blk)
}

// lookupExtent searches the extent tree node in buf (the root, or a block
// read from disk) for file block blk. height is the most the node may
// claim; limit is the run length the parent allows (the distance to the next
// sibling's first block).
func (f *fileData) lookupExtent(buf []byte, blk uint64, maxHeight uint16, limit uint64) (phys, run uint64, err error) {
	var hdr disklayout.ExtentHeader
	hdr.UnmarshalBytes(buf)
	entries := uint64(hdr.NumEntries)
	if hdr.Magic != disklayout.ExtentMagic || hdr.Height > maxHeight ||
		hdr.NumEntries > hdr.MaxEntries || disklayout.ExtentHeaderSize+entries*disklayout.ExtentEntrySize > uint64(len(buf)) {
		return 0, 0, linuxerr.EIO
	}
	entry := func(i uint64) []byte {
		off := disklayout.ExtentHeaderSize + i*disklayout.ExtentEntrySize
		return buf[off : off+disklayout.ExtentEntrySize]
	}
	first := func(i uint64) uint64 { return uint64(binary.LittleEndian.Uint32(entry(i))) }
	// The last entry that starts at or before blk.
	found := int64(sort.Search(int(entries), func(i int) bool { return first(uint64(i)) > blk })) - 1
	// next is where the entry after found starts: where a hole ends.
	next := func() uint64 {
		if uint64(found+1) < entries {
			return first(uint64(found + 1))
		}
		return blk + limit
	}
	clampLimit := func(r uint64) uint64 { return min(r, limit) }
	if found < 0 {
		return 0, clampLimit(next() - blk), nil
	}
	if hdr.Height == 0 {
		var ex disklayout.Extent
		ex.UnmarshalBytes(entry(uint64(found)))
		n := uint64(ex.Length)
		unwritten := n > uninitExtentLen
		if unwritten {
			n -= uninitExtentLen
		}
		start := uint64(ex.FirstFileBlock)
		if blk >= start+n {
			return 0, clampLimit(next() - blk), nil // a hole after this extent
		}
		p := ex.PhysicalBlock()
		if p == 0 || p+n > f.fs.blocks {
			return 0, 0, linuxerr.EIO
		}
		if unwritten {
			return 0, clampLimit(start + n - blk), nil
		}
		return p + (blk - start), clampLimit(start + n - blk), nil
	}
	var idx disklayout.ExtentIdx
	idx.UnmarshalBytes(entry(uint64(found)))
	child := idx.PhysicalBlock()
	if child == 0 || child >= f.fs.blocks {
		return 0, 0, linuxerr.EIO
	}
	node := make([]byte, f.fs.blockSize)
	if err := f.fs.readAt(node, child*f.fs.blockSize); err != nil {
		return 0, 0, err
	}
	return f.lookupExtent(node, blk, hdr.Height-1, clampLimit(next()-blk))
}

// lookupBlockMap maps file block blk through the direct, indirect, doubly and
// triply indirect blocks of an ext2/3 inode.
func (f *fileData) lookupBlockMap(blk uint64) (phys, run uint64, err error) {
	bs := f.fs.blockSize
	ppb := bs / 4 // block numbers per indirect block
	iptr := func(i uint64) uint64 { return uint64(binary.LittleEndian.Uint32(f.iblock[i*4:])) }

	if blk < numDirectBlks {
		return f.leafRun(blk, func(i uint64) (uint64, error) { return iptr(i), nil }, numDirectBlks)
	}
	idx := blk - numDirectBlks
	for level := uint64(1); level <= 3; level++ {
		span := uint64(1) // file blocks covered by one entry of this level's top block
		for i := uint64(1); i < level; i++ {
			span *= ppb
		}
		total := span * ppb
		if idx >= total {
			idx -= total
			continue
		}
		// Walk down from the pointer in i_block.
		ptr := iptr(numDirectBlks + level - 1)
		for l := level; l >= 1; l-- {
			if ptr == 0 {
				// Everything below is a hole; it lasts until the end of this subtree.
				sub := uint64(1)
				for i := uint64(0); i < l; i++ {
					sub *= ppb
				}
				return 0, sub - idx%sub, nil
			}
			if ptr >= f.fs.blocks {
				return 0, 0, linuxerr.EIO
			}
			blkBuf := make([]byte, bs)
			if err := f.fs.readAt(blkBuf, ptr*bs); err != nil {
				return 0, 0, err
			}
			get := func(i uint64) (uint64, error) { return uint64(binary.LittleEndian.Uint32(blkBuf[i*4:])), nil }
			if l == 1 {
				return f.leafRun(idx, get, ppb)
			}
			sub := uint64(1)
			for i := uint64(1); i < l; i++ {
				sub *= ppb
			}
			ptr, _ = get(idx / sub)
			idx %= sub
		}
	}
	return 0, holeRun, nil // beyond what a block map can address
}

// leafRun returns the mapping of entry i (of n) of a table of data block
// numbers, and how many following entries continue it contiguously (or are
// holes too).
func (f *fileData) leafRun(i uint64, get func(uint64) (uint64, error), n uint64) (uint64, uint64, error) {
	p, _ := get(i)
	if p >= f.fs.blocks {
		return 0, 0, linuxerr.EIO
	}
	run := uint64(1)
	for j := i + 1; j < n; j++ {
		q, _ := get(j)
		if p == 0 && q != 0 || p != 0 && q != p+(j-i) {
			break
		}
		run++
	}
	return p, run, nil
}
