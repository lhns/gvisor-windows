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

package nlmsg

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
)

// try runs f and turns a panic into an error, so the test reports it instead
// of taking the binary down.
func try(f func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panicked: %v", p)
		}
	}()
	return f()
}

const maxPayload = math.MaxUint16 - linux.NetlinkAttrHeaderSize

func TestTryPutAttrBounds(t *testing.T) {
	for _, tc := range []struct {
		name string
		n    int
		want error
	}{
		{"largest", maxPayload, nil},
		{"one over", maxPayload + 1, ErrAttrTooLarge},
		{"far over", 100000, ErrAttrTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &Message{}
			err := try(func() error { return m.TryPutAttr(1, primitive.AsByteSlice(make([]byte, tc.n))) })
			if !errors.Is(err, tc.want) {
				t.Fatalf("TryPutAttr(%d bytes) = %v, want %v", tc.n, err, tc.want)
			}
			if tc.want != nil && len(m.Buffer()) != 0 {
				t.Errorf("a refused attribute left %d bytes in the message", len(m.Buffer()))
			}
		})
	}
}

func TestTryPutAttrStringBounds(t *testing.T) {
	// The string needs its NUL, so the longest one is one byte shorter.
	for _, tc := range []struct {
		name string
		n    int
		want error
	}{
		{"largest", maxPayload - 1, nil},
		{"one over", maxPayload, ErrAttrTooLarge},
		{"far over", 100000, ErrAttrTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &Message{}
			err := try(func() error { return m.TryPutAttrString(1, strings.Repeat("a", tc.n)) })
			if !errors.Is(err, tc.want) {
				t.Fatalf("TryPutAttrString(%d bytes) = %v, want %v", tc.n, err, tc.want)
			}
			if tc.want != nil && len(m.Buffer()) != 0 {
				t.Errorf("a refused attribute left %d bytes in the message", len(m.Buffer()))
			}
		})
	}
}

func TestTryPutNestedAttrBounds(t *testing.T) {
	var small, big NestedAttr
	small.PutAttr(2, primitive.AsByteSlice(make([]byte, 100)))
	big.PutAttr(2, primitive.AsByteSlice(make([]byte, maxPayload-linux.NetlinkAttrHeaderSize)))
	big.PutAttr(3, primitive.AsByteSlice(make([]byte, 8)))

	m := &Message{}
	if err := try(func() error { return m.TryPutNestedAttr(1, small) }); err != nil {
		t.Fatalf("small nested attribute: %v", err)
	}
	n := len(m.Buffer())
	if err := try(func() error { return m.TryPutNestedAttr(1, big) }); !errors.Is(err, ErrAttrTooLarge) {
		t.Fatalf("oversized nested attribute = %v, want %v", err, ErrAttrTooLarge)
	}
	if len(m.Buffer()) != n {
		t.Errorf("a refused attribute grew the message from %d to %d bytes", n, len(m.Buffer()))
	}
}

func TestTryPutNestedAttrTypeBounds(t *testing.T) {
	var n NestedAttr
	if err := try(func() error { return n.TryPutAttr(1, primitive.AsByteSlice(make([]byte, 100000))) }); !errors.Is(err, ErrAttrTooLarge) {
		t.Fatalf("NestedAttr.TryPutAttr = %v, want %v", err, ErrAttrTooLarge)
	}
	if err := try(func() error { return n.TryPutAttrString(1, strings.Repeat("a", 100000)) }); !errors.Is(err, ErrAttrTooLarge) {
		t.Fatalf("NestedAttr.TryPutAttrString = %v, want %v", err, ErrAttrTooLarge)
	}
	if len(n) != 0 {
		t.Errorf("refused attributes left %d bytes", len(n))
	}
}

// A checked put of an attribute that fits is the same bytes as the plain put.
func TestTryPutMatchesPut(t *testing.T) {
	a, b := &Message{}, &Message{}
	a.PutAttr(1, primitive.AsByteSlice([]byte("abc")))
	a.PutAttrString(2, "name")
	if err := b.TryPutAttr(1, primitive.AsByteSlice([]byte("abc"))); err != nil {
		t.Fatal(err)
	}
	if err := b.TryPutAttrString(2, "name"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Buffer(), b.Buffer()) {
		t.Errorf("TryPut bytes %x, Put bytes %x", b.Buffer(), a.Buffer())
	}
}

// PutAttrString must not wrap its 16-bit length silently.
func TestPutAttrStringOverflowPanics(t *testing.T) {
	m := &Message{}
	err := try(func() error {
		m.PutAttrString(1, strings.Repeat("a", maxPayload))
		return nil
	})
	if err == nil {
		t.Fatalf("PutAttrString of %d bytes wrapped the attribute length (message is %d bytes)", maxPayload, len(m.Buffer()))
	}
}
