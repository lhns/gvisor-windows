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
	"errors"
	"io"
	"math/rand"
	"testing"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/ext/disklayout"
)

const (
	testBlockSize = 1024
	testBlocks    = 400
)

// newImage returns an image of testBlocks blocks of 1 KiB in which block n
// holds the byte n in every position, so that a read shows which block it
// came from. Metadata blocks are overwritten whole.
func newImage() []byte {
	img := make([]byte, testBlocks*testBlockSize)
	for b := 0; b < testBlocks; b++ {
		for i := 0; i < testBlockSize; i++ {
			img[b*testBlockSize+i] = byte(b)
		}
	}
	return img
}

func testFS(img []byte) *filesystem {
	return &filesystem{dev: bytes.NewReader(img), blockSize: testBlockSize, blocks: testBlocks}
}

// putPtrs overwrites block b of img with the little-endian u32s ptrs, then
// zeros.
func putPtrs(img []byte, b int, ptrs ...uint32) {
	blk := img[b*testBlockSize : (b+1)*testBlockSize]
	for i := 0; i < testBlockSize/4; i++ {
		var p uint32
		if i < len(ptrs) {
			p = ptrs[i]
		}
		binary.LittleEndian.PutUint32(blk[i*4:], p)
	}
}

// want is what a file reads as: block physical(blk) of each file block, or
// zeros for holes.
func wantBytes(img []byte, mapping map[uint64]uint64, size uint64) []byte {
	out := make([]byte, size)
	for off := uint64(0); off < size; off++ {
		if p, ok := mapping[off/testBlockSize]; ok {
			out[off] = img[p*testBlockSize+off%testBlockSize]
		}
	}
	return out
}

// checkReads reads f in many ways and compares with want.
func checkReads(t *testing.T, f *fileData, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if n, err := f.ReadAt(got, 0); n != len(want) || (err != nil && err != io.EOF) {
		t.Fatalf("ReadAt whole file = %d, %v; want %d", n, err, len(want))
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("whole file mismatch")
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 300; i++ {
		off := rng.Intn(len(want) + 10)
		n := rng.Intn(3000)
		buf := make([]byte, n)
		r, err := f.ReadAt(buf, int64(off))
		wantN := 0
		if off < len(want) {
			wantN = min(n, len(want)-off)
		}
		if r != wantN {
			t.Fatalf("ReadAt(%d bytes at %d) = %d, %v; want %d", n, off, r, err, wantN)
		}
		if wantN < n && err != io.EOF {
			t.Fatalf("short read at %d without EOF: %v", off, err)
		}
		if wantN > 0 && !bytes.Equal(buf[:wantN], want[off:off+wantN]) {
			t.Fatalf("content mismatch for %d bytes at %d", n, off)
		}
	}
}

func TestBlockMapFile(t *testing.T) {
	img := newImage()
	const ppb = testBlockSize / 4
	// File blocks 0-11 direct to 100-111 except block 5 (a hole); the indirect
	// block 120 maps file blocks 12.. to 170.. with a hole at 14 and a run of
	// holes after 20; the doubly indirect block 140 points at the indirect
	// block 141 (file blocks 12+ppb..) and at an absent one.
	direct := [12]uint32{}
	mapping := map[uint64]uint64{}
	for i := range direct {
		if i == 5 {
			continue
		}
		direct[i] = uint32(100 + i)
		mapping[uint64(i)] = uint64(100 + i)
	}
	ind := make([]uint32, ppb)
	for i := 0; i < 20; i++ {
		if i == 2 {
			continue
		}
		ind[i] = uint32(170 + i)
		mapping[uint64(12+i)] = uint64(170 + i)
	}
	putPtrs(img, 120, ind...)
	dbl := make([]uint32, ppb)
	dbl[0] = 141
	dbl[2] = 0 // absent
	dbl[3] = 142
	putPtrs(img, 140, dbl...)
	dind := make([]uint32, ppb)
	dind[0], dind[1] = 150, 151
	putPtrs(img, 141, dind...)
	dind2 := make([]uint32, ppb)
	dind2[7] = 160
	putPtrs(img, 142, dind2...)
	base := uint64(12 + ppb) // first file block under the doubly indirect block
	mapping[base+0], mapping[base+1] = 150, 151
	mapping[base+3*ppb+7] = 160
	fs := testFS(img)

	var iblock [60]byte
	for i, p := range direct {
		binary.LittleEndian.PutUint32(iblock[i*4:], p)
	}
	binary.LittleEndian.PutUint32(iblock[48:], 120)
	binary.LittleEndian.PutUint32(iblock[52:], 140)
	size := (base + 3*ppb + 8) * testBlockSize
	f := newFileData(fs, size-300, false, iblock[:])
	checkReads(t, f, wantBytes(img, mapping, size-300))
}

func TestBlockMapFileBounds(t *testing.T) {
	img := newImage()
	fs := testFS(img)
	var iblock [60]byte
	binary.LittleEndian.PutUint32(iblock[0:], testBlocks) // one past the end
	f := newFileData(fs, 3*testBlockSize, false, iblock[:])
	if _, err := f.ReadAt(make([]byte, 10), 0); !linuxerr.Equals(linuxerr.EIO, err) {
		t.Errorf("read through a block beyond the filesystem: %v, want EIO", err)
	}
	// A triply indirect pointer to garbage: the pointer block is read, and its
	// entries are checked in turn.
	img = newImage()
	putPtrs(img, 10, 0xffffffff)
	fs = testFS(img)
	iblock = [60]byte{}
	binary.LittleEndian.PutUint32(iblock[56:], 10)
	f = newFileData(fs, 1<<40, false, iblock[:])
	const ppb = testBlockSize / 4
	off := int64(12+ppb+ppb*ppb) * testBlockSize
	if _, err := f.ReadAt(make([]byte, 10), off); !linuxerr.Equals(linuxerr.EIO, err) {
		t.Errorf("read through a bad triple indirect pointer: %v, want EIO", err)
	}
}

// extentNode returns the bytes of an extent tree node.
func extentNode(size, height int, entries ...[]byte) []byte {
	b := make([]byte, size)
	binary.LittleEndian.PutUint16(b[0:], disklayout.ExtentMagic)
	binary.LittleEndian.PutUint16(b[2:], uint16(len(entries)))
	binary.LittleEndian.PutUint16(b[4:], uint16((size-12)/12))
	binary.LittleEndian.PutUint16(b[6:], uint16(height))
	for i, e := range entries {
		copy(b[12+i*12:], e)
	}
	return b
}

func leaf(first uint32, length uint16, start uint64) []byte {
	e := make([]byte, 12)
	binary.LittleEndian.PutUint32(e[0:], first)
	binary.LittleEndian.PutUint16(e[4:], length)
	binary.LittleEndian.PutUint16(e[6:], uint16(start>>32))
	binary.LittleEndian.PutUint32(e[8:], uint32(start))
	return e
}

func index(first uint32, child uint64) []byte {
	e := make([]byte, 12)
	binary.LittleEndian.PutUint32(e[0:], first)
	binary.LittleEndian.PutUint32(e[4:], uint32(child))
	binary.LittleEndian.PutUint16(e[8:], uint16(child>>32))
	return e
}

func TestExtentFile(t *testing.T) {
	img := newImage()
	mapping := map[uint64]uint64{}
	addExtent := func(first, n, start uint64) {
		for i := uint64(0); i < n; i++ {
			mapping[first+i] = start + i
		}
	}
	// A depth-1 tree: the root has two index entries; the first leaf has an
	// extent, a hole, an unwritten extent (reads as zeros) and a long extent.
	leaf1 := extentNode(testBlockSize, 0,
		leaf(0, 4, 200),
		leaf(6, 3, 210),
		leaf(9, uninitExtentLen+2, 220), // unwritten: not in the mapping
		leaf(20, 10, 230),
	)
	addExtent(0, 4, 200)
	addExtent(6, 3, 210)
	addExtent(20, 10, 230)
	leaf2 := extentNode(testBlockSize, 0, leaf(100, 5, 300), leaf(110, 1, 399))
	addExtent(100, 5, 300)
	addExtent(110, 1, 399)
	copy(img[50*testBlockSize:], leaf1)
	copy(img[51*testBlockSize:], leaf2)
	fs := testFS(img)
	root := extentNode(60, 1, index(0, 50), index(100, 51))
	size := uint64(112 * testBlockSize)
	f := newFileData(fs, size, true, root)
	want := wantBytes(img, mapping, size)
	checkReads(t, f, want)

	// A depth-0 tree in the inode.
	root0 := extentNode(60, 0, leaf(0, 4, 200), leaf(8, 2, 250))
	f = newFileData(fs, 10*testBlockSize, true, root0)
	m := map[uint64]uint64{0: 200, 1: 201, 2: 202, 3: 203, 8: 250, 9: 251}
	checkReads(t, f, wantBytes(img, m, 10*testBlockSize))
}

func TestExtentFileCorrupt(t *testing.T) {
	img := newImage()
	fs := testFS(img)
	cases := map[string][]byte{
		"bad magic":        append([]byte{0, 0}, extentNode(60, 0, leaf(0, 4, 200))[2:]...),
		"extent too far":   extentNode(60, 0, leaf(0, 4, testBlocks-2)),
		"extent at 0":      extentNode(60, 0, leaf(0, 4, 0)),
		"height too large": extentNode(60, 6, index(0, 50)),
		"index too far":    extentNode(60, 1, index(0, testBlocks)),
	}
	for name, root := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFileData(fs, 4*testBlockSize, true, root)
			if _, err := f.ReadAt(make([]byte, 100), 0); !linuxerr.Equals(linuxerr.EIO, err) {
				t.Errorf("err = %v, want EIO", err)
			}
		})
	}
	// An index chain that points back at its own block (a loop) ends: the
	// height has to decrease.
	img = newImage()
	copy(img[60*testBlockSize:], extentNode(testBlockSize, 1, index(0, 60)))
	fs = testFS(img)
	f := newFileData(fs, 4*testBlockSize, true, extentNode(60, 1, index(0, 60)))
	if _, err := f.ReadAt(make([]byte, 100), 0); !linuxerr.Equals(linuxerr.EIO, err) {
		t.Errorf("looping extent tree: err = %v, want EIO", err)
	}
}

func TestReadAtEOF(t *testing.T) {
	fs := testFS(newImage())
	f := newFileData(fs, 10, true, extentNode(60, 0, leaf(0, 1, 5)))
	buf := make([]byte, 100)
	n, err := f.ReadAt(buf, 5)
	if n != 5 || !errors.Is(err, io.EOF) {
		t.Errorf("ReadAt = %d, %v; want 5, EOF", n, err)
	}
	if n, err := f.ReadAt(buf, 10); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("ReadAt at the end = %d, %v; want 0, EOF", n, err)
	}
	if _, err := f.ReadAt(buf, -1); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("ReadAt at -1 = %v, want EINVAL", err)
	}
}
