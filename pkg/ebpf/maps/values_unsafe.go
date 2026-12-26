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

package maps

import (
	"encoding/binary"
	"sync/atomic"
	"unsafe"
)

// Map values live in []uint64 so they are 8-byte aligned and can be accessed
// with word-sized atomics: a program's atomic add (sync/atomic on the same
// words) racing a copy is then not a Go data race. Values may tear across
// words, as on Linux.

func newWords(n int) []uint64 { return make([]uint64, n) }

// bytesOf views the first n bytes of w. n may not exceed 8*len(w).
func bytesOf(w []uint64, n int) []byte {
	if n == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(&w[0])), n)
}

// loadValue copies len(dst) bytes (at most 8*len(src)) out of src.
func loadValue(dst []byte, src []uint64) {
	full := len(dst) / 8
	for i := 0; i < full; i++ {
		binary.NativeEndian.PutUint64(dst[i*8:], atomic.LoadUint64(&src[i]))
	}
	if n := len(dst) % 8; n != 0 {
		var b [8]byte
		binary.NativeEndian.PutUint64(b[:], atomic.LoadUint64(&src[full]))
		copy(dst[full*8:], b[:n])
	}
}

// storeValue copies src into dst. A trailing partial word keeps the bytes
// beyond len(src).
func storeValue(dst []uint64, src []byte) {
	full := len(src) / 8
	for i := 0; i < full; i++ {
		atomic.StoreUint64(&dst[i], binary.NativeEndian.Uint64(src[i*8:]))
	}
	n := len(src) % 8
	if n == 0 {
		return
	}
	for {
		old := atomic.LoadUint64(&dst[full])
		var b [8]byte
		binary.NativeEndian.PutUint64(b[:], old)
		copy(b[:n], src[full*8:])
		if atomic.CompareAndSwapUint64(&dst[full], old, binary.NativeEndian.Uint64(b[:])) {
			return
		}
	}
}
