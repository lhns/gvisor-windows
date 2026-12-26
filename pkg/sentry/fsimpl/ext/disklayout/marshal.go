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

package disklayout

import (
	"bytes"
	"encoding/binary"
)

// Marshallable is implemented by the fixed-size, little-endian on-disk
// structs of this package. The old go_marshal generated implementations are
// replaced by encoding/binary (the generator is not part of this tree); the
// structs have no padding, so binary's packed layout is the disk layout.
type Marshallable interface {
	// SizeBytes returns the size of the struct on disk.
	SizeBytes() int
	// MarshalBytes writes the struct to dst, which must be at least SizeBytes
	// long, and returns the rest of dst.
	MarshalBytes(dst []byte) []byte
	// UnmarshalBytes reads the struct from src, which must be at least
	// SizeBytes long, and returns the rest of src.
	UnmarshalBytes(src []byte) []byte
}

func marshalBytes(dst []byte, v any) []byte {
	var b bytes.Buffer
	if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
		panic(err) // v is one of our fixed-size structs.
	}
	return dst[copy(dst, b.Bytes()):]
}

func unmarshalBytes(src []byte, v any) []byte {
	n := binary.Size(v)
	if err := binary.Read(bytes.NewReader(src[:n]), binary.LittleEndian, v); err != nil {
		panic(err) // v is one of our fixed-size structs, and src is long enough.
	}
	return src[n:]
}

// SizeBytes implements Marshallable.SizeBytes.
func (x *SuperBlockOld) SizeBytes() int { return binary.Size(x) }

// MarshalBytes implements Marshallable.MarshalBytes.
func (x *SuperBlockOld) MarshalBytes(dst []byte) []byte { return marshalBytes(dst, x) }

// UnmarshalBytes implements Marshallable.UnmarshalBytes.
func (x *SuperBlockOld) UnmarshalBytes(src []byte) []byte { return unmarshalBytes(src, x) }

// SizeBytes implements Marshallable.SizeBytes.
func (x *SuperBlock32Bit) SizeBytes() int { return binary.Size(x) }

// MarshalBytes implements Marshallable.MarshalBytes.
func (x *SuperBlock32Bit) MarshalBytes(dst []byte) []byte { return marshalBytes(dst, x) }

// UnmarshalBytes implements Marshallable.UnmarshalBytes.
func (x *SuperBlock32Bit) UnmarshalBytes(src []byte) []byte { return unmarshalBytes(src, x) }

// SizeBytes implements Marshallable.SizeBytes.
func (x *SuperBlock64Bit) SizeBytes() int { return binary.Size(x) }

// MarshalBytes implements Marshallable.MarshalBytes.
func (x *SuperBlock64Bit) MarshalBytes(dst []byte) []byte { return marshalBytes(dst, x) }

// UnmarshalBytes implements Marshallable.UnmarshalBytes.
func (x *SuperBlock64Bit) UnmarshalBytes(src []byte) []byte { return unmarshalBytes(src, x) }

// SizeBytes implements Marshallable.SizeBytes.
func (x *BlockGroup32Bit) SizeBytes() int { return binary.Size(x) }

// MarshalBytes implements Marshallable.MarshalBytes.
func (x *BlockGroup32Bit) MarshalBytes(dst []byte) []byte { return marshalBytes(dst, x) }

// UnmarshalBytes implements Marshallable.UnmarshalBytes.
func (x *BlockGroup32Bit) UnmarshalBytes(src []byte) []byte { return unmarshalBytes(src, x) }

// SizeBytes implements Marshallable.SizeBytes.
func (x *BlockGroup64Bit) SizeBytes() int { return binary.Size(x) }

// MarshalBytes implements Marshallable.MarshalBytes.
func (x *BlockGroup64Bit) MarshalBytes(dst []byte) []byte { return marshalBytes(dst, x) }

// UnmarshalBytes implements Marshallable.UnmarshalBytes.
func (x *BlockGroup64Bit) UnmarshalBytes(src []byte) []byte { return unmarshalBytes(src, x) }

// SizeBytes implements Marshallable.SizeBytes.
func (x *DirentOld) SizeBytes() int { return binary.Size(x) }

// MarshalBytes implements Marshallable.MarshalBytes.
func (x *DirentOld) MarshalBytes(dst []byte) []byte { return marshalBytes(dst, x) }

// UnmarshalBytes implements Marshallable.UnmarshalBytes.
func (x *DirentOld) UnmarshalBytes(src []byte) []byte { return unmarshalBytes(src, x) }

// SizeBytes implements Marshallable.SizeBytes.
func (x *DirentNew) SizeBytes() int { return binary.Size(x) }

// MarshalBytes implements Marshallable.MarshalBytes.
func (x *DirentNew) MarshalBytes(dst []byte) []byte { return marshalBytes(dst, x) }

// UnmarshalBytes implements Marshallable.UnmarshalBytes.
func (x *DirentNew) UnmarshalBytes(src []byte) []byte { return unmarshalBytes(src, x) }

// SizeBytes implements Marshallable.SizeBytes.
func (x *InodeOld) SizeBytes() int { return binary.Size(x) }

// MarshalBytes implements Marshallable.MarshalBytes.
func (x *InodeOld) MarshalBytes(dst []byte) []byte { return marshalBytes(dst, x) }

// UnmarshalBytes implements Marshallable.UnmarshalBytes.
func (x *InodeOld) UnmarshalBytes(src []byte) []byte { return unmarshalBytes(src, x) }

// SizeBytes implements Marshallable.SizeBytes.
func (x *InodeNew) SizeBytes() int { return binary.Size(x) }

// MarshalBytes implements Marshallable.MarshalBytes.
func (x *InodeNew) MarshalBytes(dst []byte) []byte { return marshalBytes(dst, x) }

// UnmarshalBytes implements Marshallable.UnmarshalBytes.
func (x *InodeNew) UnmarshalBytes(src []byte) []byte { return unmarshalBytes(src, x) }

// SizeBytes implements Marshallable.SizeBytes.
func (x *ExtentHeader) SizeBytes() int { return binary.Size(x) }

// MarshalBytes implements Marshallable.MarshalBytes.
func (x *ExtentHeader) MarshalBytes(dst []byte) []byte { return marshalBytes(dst, x) }

// UnmarshalBytes implements Marshallable.UnmarshalBytes.
func (x *ExtentHeader) UnmarshalBytes(src []byte) []byte { return unmarshalBytes(src, x) }

// SizeBytes implements Marshallable.SizeBytes.
func (x *ExtentIdx) SizeBytes() int { return binary.Size(x) }

// MarshalBytes implements Marshallable.MarshalBytes.
func (x *ExtentIdx) MarshalBytes(dst []byte) []byte { return marshalBytes(dst, x) }

// UnmarshalBytes implements Marshallable.UnmarshalBytes.
func (x *ExtentIdx) UnmarshalBytes(src []byte) []byte { return unmarshalBytes(src, x) }

// SizeBytes implements Marshallable.SizeBytes.
func (x *Extent) SizeBytes() int { return binary.Size(x) }

// MarshalBytes implements Marshallable.MarshalBytes.
func (x *Extent) MarshalBytes(dst []byte) []byte { return marshalBytes(dst, x) }

// UnmarshalBytes implements Marshallable.UnmarshalBytes.
func (x *Extent) UnmarshalBytes(src []byte) []byte { return unmarshalBytes(src, x) }
