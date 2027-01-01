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

package elfdata

import (
	"bytes"
	"reflect"
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/mm/elfdata/elfsynth"
)

func debugGaps(b []byte) []Range { return DebugGaps(bytes.NewReader(b), int64(len(b))) }

// TestDebugGaps: the zero fill before f2 is the one gap; f3 is padded with int3,
// so there is none before it.
func TestDebugGaps(t *testing.T) {
	text := elfsynth.Text()
	file := elfsynth.Outer(text, elfsynth.Xz(elfsynth.Inner(elfsynth.Funcs())))
	want := []Range{{elfsynth.TextOff + elfsynth.F1End, elfsynth.TextOff + elfsynth.F2}}
	if got := debugGaps(file); !reflect.DeepEqual(got, want) {
		t.Errorf("DebugGaps = %v, want %v", got, want)
	}
}

// TestDebugGapsAliases: symbols with the same range (aliases) are one function;
// the order in the symbol table does not matter.
func TestDebugGapsAliases(t *testing.T) {
	f := elfsynth.Funcs()
	f = []elfsynth.Func{f[2], f[1], f[0], f[1], f[0]}
	file := elfsynth.Outer(elfsynth.Text(), elfsynth.Xz(elfsynth.Inner(f)))
	want := []Range{{elfsynth.TextOff + elfsynth.F1End, elfsynth.TextOff + elfsynth.F2}}
	if got := debugGaps(file); !reflect.DeepEqual(got, want) {
		t.Errorf("DebugGaps = %v, want %v", got, want)
	}
}

// TestDebugGapsIgnored: symbols that are not sized functions give no start, so
// no gap and no rejection.
func TestDebugGapsIgnored(t *testing.T) {
	f := elfsynth.Funcs()
	f[1] = elfsynth.Func{Value: f[1].Value, Size: f[1].Size, Type: 1} // an object, not a function
	f = append(f, elfsynth.Sym(300, 0))                               // size 0
	file := elfsynth.Outer(elfsynth.Text(), elfsynth.Xz(elfsynth.Inner(f)))
	if got := debugGaps(file); got != nil {
		t.Errorf("DebugGaps = %v, want nil", got)
	}
}

// TestDebugGapsReject: everything that is not understood returns nil.
func TestDebugGapsReject(t *testing.T) {
	text := elfsynth.Text()
	good := elfsynth.Xz(elfsynth.Inner(elfsynth.Funcs()))
	inner := elfsynth.Inner(elfsynth.Funcs())
	corrupt := bytes.Clone(good)
	corrupt[len(corrupt)/2] ^= 0xff
	f := elfsynth.Funcs()
	for _, tc := range []struct {
		name string
		file []byte
	}{
		{"no section", elfsynthNoSection(text)},
		{"not xz", elfsynth.Outer(text, []byte("not an xz stream, just text"))},
		{"corrupt xz", elfsynth.Outer(text, corrupt)},
		{"truncated xz", elfsynth.Outer(text, good[:len(good)-20])},
		{"truncated inner ELF", elfsynth.Outer(text, elfsynth.Xz(inner[:len(inner)-100]))},
		{"inner is not an ELF", elfsynth.Outer(text, elfsynth.Xz(bytes.Repeat([]byte{7}, 500)))},
		{"symbol outside PT_LOAD", elfsynth.Outer(text, elfsynth.Xz(elfsynth.Inner(append(f[:2:2],
			elfsynth.Sym(0x10000, 16)))))},
		{"symbol runs out of PT_LOAD", elfsynth.Outer(text, elfsynth.Xz(elfsynth.Inner(append(f[:2:2],
			elfsynth.Sym(380, 16)))))},
		{"overlapping symbols", elfsynth.Outer(text, elfsynth.Xz(elfsynth.Inner(append(f[:2:2],
			elfsynth.Sym(F2Mid, 40)))))},
	} {
		if got := debugGaps(tc.file); got != nil {
			t.Errorf("%s: DebugGaps = %v, want nil", tc.name, got)
		}
	}
}

// F2Mid is inside f2 (which is [128, 138)).
const F2Mid = 132

// TestDebugGapsSize: a decompressed size over the cap is refused.
func TestDebugGapsSize(t *testing.T) {
	big := make([]byte, debugMaxInflate+1)
	copy(big, elfsynth.Inner(elfsynth.Funcs()))
	file := elfsynth.Outer(elfsynth.Text(), elfsynth.Xz(big))
	if got := debugGaps(file); got != nil {
		t.Errorf("DebugGaps = %v, want nil", got)
	}
}

// elfsynthNoSection is a file whose .gnu_debugdata is named something else.
func elfsynthNoSection(text []byte) []byte {
	b := elfsynth.Outer(text, elfsynth.Xz(elfsynth.Inner(elfsynth.Funcs())))
	return bytes.Replace(b, []byte(".gnu_debugdata"), []byte(".gnu_debugdatx"), 1)
}
