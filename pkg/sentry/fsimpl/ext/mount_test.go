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
	"encoding/binary"
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// Offsets in the superblock, which is at 1024 in the image.
const (
	sbLogBlockSize     = 0x18
	sbBlocksPerGroup   = 0x20
	sbInodesPerGroup   = 0x28
	sbMagic            = 0x38
	sbInodeSize        = 0x58
	sbFeatureIncompat  = 0x60
	sbFeatureRoCompat  = 0x64
	sbDescSize         = 0xfe
	sbBlocksCount      = 0x04
	imageSuperBlockOff = 1024
)

func readImage(t *testing.T, name string) []byte {
	t.Helper()
	img, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// mutate returns a copy of img with fn applied to its superblock.
func mutate(img []byte, fn func(sb []byte)) []byte {
	out := append([]byte(nil), img...)
	fn(out[imageSuperBlockOff : imageSuperBlockOff+1024])
	return out
}

func orU32(sb []byte, off int, v uint32) {
	binary.LittleEndian.PutUint32(sb[off:], binary.LittleEndian.Uint32(sb[off:])|v)
}

// TestMountFeatures: the features of the redroid payloads are accepted, those
// that change how data is read and are not implemented are refused.
func TestMountFeatures(t *testing.T) {
	ext2 := readImage(t, ext2ImagePath)
	ext4 := readImage(t, ext4ImagePath)
	tests := []struct {
		name string
		img  []byte
		want *errors.Error
	}{
		{"plain ext2", ext2, nil},
		{"plain ext4", ext4, nil},
		// ro_compat features that do not affect reading.
		{"shared_blocks", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureRoCompat, 0x4000) }), nil},
		{"huge_file dir_nlink extra_isize gdt_csum", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureRoCompat, 0x8|0x20|0x40|0x10) }), nil},
		{"metadata_csum", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureRoCompat, 0x400) }), nil},
		{"csum_seed", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureIncompat, 0x2000) }), nil},
		{"read-only feature flag", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureRoCompat, 0x1000) }), nil},
		// Incompatible features that are not implemented.
		{"compression", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureIncompat, 0x1) }), linuxerr.EINVAL},
		{"needs_recovery", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureIncompat, 0x4) }), linuxerr.EINVAL},
		{"journal_dev", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureIncompat, 0x8) }), linuxerr.EINVAL},
		{"meta_bg", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureIncompat, 0x10) }), linuxerr.EINVAL},
		{"mmp", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureIncompat, 0x100) }), linuxerr.EINVAL},
		{"ea_inode", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureIncompat, 0x400) }), linuxerr.EINVAL},
		{"inline_data", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureIncompat, 0x8000) }), linuxerr.EINVAL},
		{"encrypt", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureIncompat, 0x10000) }), linuxerr.EINVAL},
		{"casefold", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureIncompat, 0x20000) }), linuxerr.EINVAL},
		{"unknown incompat bit", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureIncompat, 0x80000000) }), linuxerr.EINVAL},
		{"bigalloc", mutate(ext2, func(sb []byte) { orU32(sb, sbFeatureRoCompat, 0x200) }), linuxerr.EINVAL},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, _, _, tearDown, err := setUpDev(t, bytes.NewReader(test.img), int64(len(test.img)))
			if test.want == nil {
				if err != nil {
					t.Fatalf("mount: %v", err)
				}
				tearDown()
				return
			}
			if !linuxerr.Equals(test.want, err) {
				t.Errorf("mount: %v, want %v", err, test.want)
			}
		})
	}
}

// TestMountCorruptSuperBlock: nothing read from the superblock is trusted.
func TestMountCorruptSuperBlock(t *testing.T) {
	ext2 := readImage(t, ext2ImagePath)
	ext4 := readImage(t, ext4ImagePath)
	put32 := func(off int, v uint32) func([]byte) {
		return func(sb []byte) { binary.LittleEndian.PutUint32(sb[off:], v) }
	}
	put16 := func(off int, v uint16) func([]byte) {
		return func(sb []byte) { binary.LittleEndian.PutUint16(sb[off:], v) }
	}
	tests := []struct {
		name string
		img  []byte
		want *errors.Error
	}{
		{"bad magic", mutate(ext2, put16(sbMagic, 0xef54)), linuxerr.EINVAL},
		{"block size 8k", mutate(ext2, put32(sbLogBlockSize, 3)), linuxerr.EINVAL},
		{"block size overflow", mutate(ext2, put32(sbLogBlockSize, 0xffffffff)), linuxerr.EINVAL},
		{"no blocks per group", mutate(ext2, put32(sbBlocksPerGroup, 0)), linuxerr.EINVAL},
		{"huge blocks per group", mutate(ext2, put32(sbBlocksPerGroup, 1<<30)), linuxerr.EINVAL},
		{"no inodes per group", mutate(ext2, put32(sbInodesPerGroup, 0)), linuxerr.EINVAL},
		{"inodes per group mismatch", mutate(ext2, put32(sbInodesPerGroup, 8)), linuxerr.EINVAL},
		{"more blocks than the device", mutate(ext2, put32(sbBlocksCount, 1<<20)), linuxerr.EINVAL},
		{"no blocks", mutate(ext2, put32(sbBlocksCount, 0)), linuxerr.EINVAL},
		{"inode size 100", mutate(ext2, put16(sbInodeSize, 100)), linuxerr.EINVAL},
		{"inode size 8k", mutate(ext2, put16(sbInodeSize, 8192)), linuxerr.EINVAL},
		{"descriptor size 33", mutate(ext4, put16(sbDescSize, 33)), linuxerr.EINVAL},
		{"descriptor size 32 with 64bit", mutate(ext4, put16(sbDescSize, 32)), linuxerr.EINVAL},
		{"truncated before the superblock", ext2[:1500], linuxerr.EIO},
		{"truncated group descriptors", ext2[:2048], linuxerr.EINVAL},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, _, _, tearDown, err := setUpDev(t, bytes.NewReader(test.img), int64(len(test.img)))
			if err == nil {
				tearDown()
				t.Fatalf("mount succeeded, want %v", test.want)
			}
			if !linuxerr.Equals(test.want, err) {
				t.Errorf("mount: %v, want %v", err, test.want)
			}
		})
	}
}

// TestCorruptDirectory: a directory entry that does not fit fails the lookup
// and the iteration with EIO instead of reading out of bounds.
func TestCorruptDirectory(t *testing.T) {
	for _, image := range []string{ext2ImagePath, ext4ImagePath} {
		t.Run(image, func(t *testing.T) {
			img := readImage(t, image)
			_, _, root, tearDown, err := setUpDev(t, bytes.NewReader(img), int64(len(img)))
			if err != nil {
				t.Fatal(err)
			}
			fs := root.Mount().Filesystem().Impl().(*filesystem)
			phys, _, err := fs.root.inode.data.lookup(0)
			if err != nil || phys == 0 {
				t.Fatalf("root block: %d, %v", phys, err)
			}
			blockSize := fs.blockSize
			tearDown()

			// The rec_len of the first entry: too small, unaligned, too large.
			for _, recLen := range []uint16{0, 3, 8, 4000} {
				bad := append([]byte(nil), img...)
				binary.LittleEndian.PutUint16(bad[phys*blockSize+4:], recLen)
				_, _, root, tearDown, err := setUpDev(t, bytes.NewReader(bad), int64(len(bad)))
				if err != nil {
					t.Fatal(err)
				}
				fs := root.Mount().Filesystem().Impl().(*filesystem)
				if _, err := fs.root.inode.lookup("file.txt"); !linuxerr.Equals(linuxerr.EIO, err) {
					t.Errorf("rec_len %d: lookup: %v, want EIO", recLen, err)
				}
				if err := fs.root.inode.scanDir(0, func(*direntInfo) bool { return true }); !linuxerr.Equals(linuxerr.EIO, err) {
					t.Errorf("rec_len %d: scanDir: %v, want EIO", recLen, err)
				}
				tearDown()
			}
		})
	}
}
