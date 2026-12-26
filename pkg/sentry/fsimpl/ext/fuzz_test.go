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
	"bytes"
	"os"
	"testing"
)

// FuzzImage mounts an arbitrary image and walks it: superblock, group
// descriptors, inodes, extent trees and block maps, directory entries,
// symlinks. Whatever the image holds, nothing may panic or read out of bounds.
// The seeds are the tiny images and mutations of them.
func FuzzImage(f *testing.F) {
	for _, name := range []string{ext2ImagePath, ext3ImagePath, ext4ImagePath} {
		img, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(img)
		// An extent tree with a bad header, a bad rec_len in the root directory.
		f.Add(mutate(img, func(sb []byte) { orU32(sb, sbFeatureRoCompat, 0x4000) }))
	}
	f.Fuzz(func(t *testing.T, img []byte) {
		walkImage(img)
	})
}

// walkImage reads everything reachable from the root of img, within a budget.
func walkImage(img []byte) {
	dev := bytes.NewReader(img)
	sb, bgs, err := readSuperBlockAndGroups(dev, int64(len(img)))
	if err != nil {
		return
	}
	fs := newFilesystem(dev, func() {}, nil, 0, sb, bgs)
	budget := 300
	buf := make([]byte, 8192)
	var visit func(in *inode, depth int)
	visit = func(in *inode, depth int) {
		if budget <= 0 {
			return
		}
		budget--
		switch {
		case in.isRegular():
			in.data.ReadAt(buf, 0)
			in.data.ReadAt(buf, int64(in.size/2))
			in.data.ReadAt(buf[:100], int64(in.size)-50)
			in.data.ReadAt(buf[:1], 1<<40)
		case in.isSymlink():
			in.readlink()
		case in.isDir() && depth < 6:
			in.scanDir(0, func(d *direntInfo) bool {
				in.lookup(string(d.name))
				if child, err := fs.getInode(d.ino); err == nil && child != in {
					visit(child, depth+1)
				}
				return budget > 0
			})
			in.scanDir(uint64(len(buf)/2+3), func(*direntInfo) bool { return true })
		}
	}
	if root, err := fs.getInode(2); err == nil {
		visit(root, 0)
	}
	fs.getInode(sb.InodesCount())
	fs.getInode(sb.InodesCount() + 1)
	fs.getInode(0)
}

// FuzzFileData reads a file whose i_block and blocks are arbitrary: extent
// trees and block maps as an attacker writes them.
func FuzzFileData(f *testing.F) {
	img := newImage()
	copy(img[50*testBlockSize:], extentNode(testBlockSize, 0, leaf(0, 4, 200), leaf(8, 2, 250)))
	f.Add(true, extentNode(60, 1, index(0, 50)), img)
	f.Add(true, extentNode(60, 0, leaf(0, 4, 200)), img)
	f.Add(false, bytes.Repeat([]byte{12, 0, 0, 0}, 15), img)
	f.Fuzz(func(t *testing.T, extents bool, iblock, blocks []byte) {
		if len(blocks) > testBlocks*testBlockSize {
			blocks = blocks[:testBlocks*testBlockSize]
		}
		image := make([]byte, testBlocks*testBlockSize)
		copy(image, blocks)
		fd := newFileData(testFS(image), 1<<20, extents, iblock[:min(len(iblock), 60)])
		buf := make([]byte, 5000)
		for _, off := range []int64{0, 1, 1023, 4096, 100000, 1<<20 - 100} {
			fd.ReadAt(buf, off)
		}
	})
}
