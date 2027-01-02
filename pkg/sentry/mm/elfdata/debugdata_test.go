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
	} {
		if got := debugGaps(tc.file); got != nil {
			t.Errorf("%s: DebugGaps = %v, want nil", tc.name, got)
		}
	}
}

// F2Mid is inside f2 (which is [128, 138)).
const F2Mid = 132

// TestDebugGapsOverlap: overlapping symbols are legitimate ELF shapes (nested
// labels, aliases of different sizes, CFI jump table entries) and do not reject the
// file. The gap before f2 is the same, and none is added or lost.
func TestDebugGapsOverlap(t *testing.T) {
	f := elfsynth.Funcs()
	want := []Range{{elfsynth.TextOff + elfsynth.F1End, elfsynth.TextOff + elfsynth.F2}}
	for _, tc := range []struct {
		name string
		add  []elfsynth.Func
	}{
		{"nested inside f2", []elfsynth.Func{elfsynth.Sym(F2Mid, 4)}},
		{"alias of f2 with another size", []elfsynth.Func{elfsynth.Sym(elfsynth.F2, 4)}},
		{"partial overlap, past the end of f2", []elfsynth.Func{elfsynth.Sym(F2Mid, 40)}},
		// jump table entries: 8 bytes apart, each as long as the rest of the table.
		{"stride entries with the table size", []elfsynth.Func{
			elfsynth.Sym(160, 24), elfsynth.Sym(168, 24), elfsynth.Sym(176, 24)}},
	} {
		file := elfsynth.Outer(elfsynth.Text(), elfsynth.Xz(elfsynth.Inner(append(f[:3:3], tc.add...))))
		if got := debugGaps(file); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: DebugGaps = %v, want %v", tc.name, got, want)
		}
	}
}

// TestDebugGapsOverlapNoGapInside: a symbol that starts inside an earlier symbol's
// extent gets no gap, even if the bytes before it are zero: they are inside the
// earlier symbol.
func TestDebugGapsOverlapNoGapInside(t *testing.T) {
	f := elfsynth.Funcs()
	f[0] = elfsynth.Sym(0, elfsynth.F2+4) // f1 as long as the fill and the start of f2
	file := elfsynth.Outer(elfsynth.Text(), elfsynth.Xz(elfsynth.Inner(f)))
	if got := debugGaps(file); got != nil {
		t.Errorf("DebugGaps = %v, want nil", got)
	}
}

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

// TestDebugGapsPrefilter: a file whose code has no 0x65 at a 16-aligned address after
// an odd zero fill that follows a transfer returns nil without the section being
// read: it is corrupt, so it would otherwise be rejected as "xz".
func TestDebugGapsPrefilter(t *testing.T) {
	corrupt := elfsynth.Xz(elfsynth.Inner(elfsynth.Funcs()))
	corrupt[len(corrupt)/2] ^= 0xff

	// The default text has 15 zeros after a ret (c3) before the 0x65 at F2.
	withText := func(edit func(t []byte)) []byte {
		t := elfsynth.Text()
		edit(t)
		return t
	}
	const ret = elfsynth.F1End - 1
	for _, tc := range []struct {
		name string
		text []byte
		skip bool
	}{
		{"odd fill after ret", elfsynth.Text(), false},
		{"odd fill after jmp rel32 ending in zeros", withText(func(t []byte) {
			copy(t[ret-4:], []byte{0xe9, 0, 0, 0, 0}) // the operand's zeros join the fill
		}), false},
		{"odd fill after jmp *%rax", withText(func(t []byte) { copy(t[ret-1:], []byte{0xff, 0xe0}) }), false},
		{"even fill", withText(func(t []byte) { t[ret], t[ret+1] = 0, 0xc3 }), true},
		{"odd fill after a non-transfer byte", withText(func(t []byte) { t[ret] = 0x90 }), true},
		{"no zero before the 0x65", withText(func(t []byte) { t[elfsynth.F2-1] = 0xc3 }), true},
		{"0x65 off the 16-byte grid", withText(func(t []byte) {
			copy(t[elfsynth.F2:], []byte{0, 0x65, 0x48, 0x8b, 0x04, 0x25, 0xd8, 0, 0, 0})
		}), true},
	} {
		skipped, xzRejected := RefusalCount("debugdata skipped, no candidate"), RefusalCount("debugdata rejected, xz")
		if got := debugGaps(elfsynth.Outer(tc.text, corrupt)); got != nil {
			t.Errorf("%s: DebugGaps = %v, want nil", tc.name, got)
		}
		if got := RefusalCount("debugdata skipped, no candidate") - skipped; (got == 1) != tc.skip {
			t.Errorf("%s: skipped %d times, want skip=%v", tc.name, got, tc.skip)
		}
		if got := RefusalCount("debugdata rejected, xz") - xzRejected; (got == 1) == tc.skip {
			t.Errorf("%s: rejected as xz %d times, section read = %v, want %v", tc.name, got, got == 1, !tc.skip)
		}
	}
	// A valid file without a candidate still gives nothing.
	noFill := withText(func(t []byte) { t[elfsynth.F2-1] = 0xc3 })
	if got := debugGaps(elfsynth.Outer(noFill, elfsynth.Xz(elfsynth.Inner(elfsynth.Funcs())))); got != nil {
		t.Errorf("no candidate: DebugGaps = %v, want nil", got)
	}
}

// TestDebugGapsPrefilterBlocks: the decision does not depend on where the block
// boundaries fall, with the candidate (the 0x65 at F2) at the end of a block, at the
// start of the next one and inside it, and for the no-candidate text.
func TestDebugGapsPrefilterBlocks(t *testing.T) {
	old := swallowBlock
	defer func() { swallowBlock = old }()
	corrupt := elfsynth.Xz(elfsynth.Inner(elfsynth.Funcs()))
	corrupt[len(corrupt)/2] ^= 0xff
	noCand := elfsynth.Text()
	noCand[elfsynth.F2-1] = 0xc3
	for _, blk := range []uint64{16, 32, elfsynth.F2 - 1, elfsynth.F2, elfsynth.F2 + 1, 1 << 20} {
		swallowBlock = blk
		for _, tc := range []struct {
			text []byte
			skip bool
		}{{elfsynth.Text(), false}, {noCand, true}} {
			skipped := RefusalCount("debugdata skipped, no candidate")
			if got := debugGaps(elfsynth.Outer(tc.text, corrupt)); got != nil {
				t.Errorf("block %d: DebugGaps = %v, want nil", blk, got)
			}
			if got := RefusalCount("debugdata skipped, no candidate") - skipped; (got == 1) != tc.skip {
				t.Errorf("block %d: skipped %d times, want skip=%v", blk, got, tc.skip)
			}
		}
	}
}
