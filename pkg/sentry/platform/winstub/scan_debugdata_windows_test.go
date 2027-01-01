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

//go:build windows && amd64

package winstub

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/mm/elfdata/elfsynth"
)

// TestScanDebugGap: zero fill of odd length before an aligned function decodes in
// step as `00 65 48`, which swallows the 0x65 of the function's first instruction
// (`mov %gs:0xd8,%rax`: libart's nterp handlers). The function start that the
// file's .gnu_debugdata gives is a data range (the fill is not code), the
// platform masks it and the decode starts at the function (ADR 0089). The ranges
// come from mm.ELFTextData on a synthetic file, as for a mapped file.
func TestScanDebugGap(t *testing.T) {
	text := elfsynth.Text()
	file := elfsynth.Outer(text, elfsynth.Xz(elfsynth.Inner(elfsynth.Funcs())))
	td := mm.ELFTextData(bytes.NewReader(file), int64(len(file)))
	if td == nil {
		t.Fatalf("no text data for the file")
	}
	// The ranges inside the text, relative to it.
	var d []rng
	for _, r := range td.Ranges {
		if r.Start >= elfsynth.TextOff && r.End <= elfsynth.TextOff+uint64(len(text)) {
			d = append(d, rng{r.Start - elfsynth.TextOff, r.End - elfsynth.TextOff})
		}
	}
	if len(d) != 1 || d[0] != (rng{elfsynth.F1End, elfsynth.F2}) {
		t.Fatalf("data ranges in the text %v (all: %v), want the zero fill [%d,%d)", d, td.Ranges, elfsynth.F1End, elfsynth.F2)
	}
	code := bytes.Clone(text)
	maskData(code, 0, d)
	var got []int
	for _, s := range scanText(code, 0, true, nil).sites {
		if s.fs {
			got = append(got, s.off)
		}
	}
	if len(got) != 1 || got[0] != elfsynth.F2 {
		t.Errorf("%%gs sites with the gap masked %v, want [%d]", got, elfsynth.F2)
	}
}
