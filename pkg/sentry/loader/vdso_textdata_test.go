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

//go:build amd64

package loader

import (
	"bytes"
	"debug/elf"
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/loader/vdsodata"
	"gvisor.dev/gvisor/pkg/sentry/mm"
)

// TestVDSOTextData: the vDSO is mapped with text data that covers every allocated
// section of its executable segment that is not code (.dynstr above all, whose 0x65
// bytes decode as %gs instructions), and no code: a patching platform must scan only
// .text (ADR 0029, 0086).
func TestVDSOTextData(t *testing.T) {
	old := mm.TextDataHints
	mm.TextDataHints = true
	defer func() { mm.TextDataHints = old }()
	td := vdsoTextData()
	if td == nil || td.Lazy {
		t.Fatalf("vDSO text data %+v, want data ranges", td)
	}
	f, err := elf.NewFile(bytes.NewReader(vdsodata.Binary))
	if err != nil {
		t.Fatal(err)
	}
	var exec []*elf.Prog
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 {
			exec = append(exec, p)
		}
	}
	inExec := func(s *elf.Section) bool {
		for _, p := range exec {
			if s.Offset >= p.Off && s.Offset+s.Size <= p.Off+p.Filesz {
				return true
			}
		}
		return false
	}
	covered := func(lo, hi uint64) bool {
		for _, r := range td.Ranges {
			if r.Start <= lo && hi <= r.End {
				return true
			}
		}
		return false
	}
	overlaps := func(lo, hi uint64) bool {
		for _, r := range td.Ranges {
			if r.Start < hi && lo < r.End {
				return true
			}
		}
		return false
	}
	n := 0
	for _, s := range f.Sections {
		if s.Flags&elf.SHF_ALLOC == 0 || s.Type == elf.SHT_NOBITS || s.Size == 0 || !inExec(s) {
			continue
		}
		lo, hi := s.Offset, s.Offset+s.Size
		if s.Flags&elf.SHF_EXECINSTR != 0 {
			if overlaps(lo, hi) {
				t.Errorf("code section %s [%#x,%#x) overlaps the data ranges %v", s.Name, lo, hi, td.Ranges)
			}
			continue
		}
		n++
		if !covered(lo, hi) {
			t.Errorf("section %s [%#x,%#x) is not in the data ranges %v", s.Name, lo, hi, td.Ranges)
		}
	}
	// The sections the image maps without allocating them (.symtab, .strtab: strings
	// like "vdso_time.cc" whose 0x65 bytes decode as %gs instructions) are data too.
	for _, s := range f.Sections {
		if s.Flags&elf.SHF_ALLOC != 0 || s.Type == elf.SHT_NOBITS || s.Type == elf.SHT_NULL || s.Size == 0 {
			continue
		}
		if lo, hi := s.Offset, s.Offset+s.Size; !covered(lo, hi) {
			t.Errorf("non-allocated section %s [%#x,%#x) is not in the data ranges %v", s.Name, lo, hi, td.Ranges)
		}
	}
	if n == 0 || f.Section(".dynstr") == nil {
		t.Fatalf("the vDSO has no data sections in its executable segment (%d): the test checks nothing", n)
	}
	mm.TextDataHints = false
	if td := vdsoTextData(); td != nil {
		t.Errorf("text data %+v without TextDataHints, want none", td)
	}
}
