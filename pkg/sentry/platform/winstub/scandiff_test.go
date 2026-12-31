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

package winstub

import (
	"debug/elf"
	"fmt"
	"math/rand"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// scanTexts returns the texts TestScanDifferential sweeps: the executable
// segments of the ELF files in WINSTUB_SCAN_BINARIES (CI fetches the engine's
// podman, python3 and libraries and busybox; every one must be there), the test
// binary itself (up to 6 MiB of it, as raw bytes if it is not ELF) and random
// bytes.
func scanTexts(t *testing.T) map[string][]byte {
	texts := map[string][]byte{}
	addELFTexts(t, texts, "WINSTUB_SCAN_BINARIES")
	if exe, err := os.Executable(); err == nil {
		if b, err := os.ReadFile(exe); err == nil {
			texts["test binary"] = b[:min(len(b), 6<<20)]
		}
	}
	rnd := make([]byte, 1<<20)
	rand.New(rand.NewSource(1)).Read(rnd)
	texts["random"] = rnd
	return texts
}

// addELFTexts adds the executable segments of the ELF files that the
// environment variable env lists to texts.
func addELFTexts(t *testing.T, texts map[string][]byte, env string) {
	for _, f := range strings.Fields(os.Getenv(env)) {
		e, err := elf.Open(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for i, p := range e.Progs {
			if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
				continue
			}
			b := make([]byte, p.Filesz)
			if _, err := p.ReadAt(b, 0); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			texts[fmt.Sprintf("%s#%d", f, i)] = b
		}
		e.Close()
	}
}

// sameScan reports the first difference between two scan results. (The old
// sweep left the range's start in the target of instructions without one.)
func sameScan(a, b *scanResult) string {
	if a.pairs != b.pairs || a.tail0f != b.tail0f || a.end15 != b.end15 {
		return fmt.Sprintf("pairs %d/%d, tail0f %v/%v, end15 %d/%d", a.pairs, b.pairs, a.tail0f, b.tail0f, a.end15, b.end15)
	}
	if !reflect.DeepEqual(a.tailB, b.tailB) {
		return fmt.Sprintf("tailB %v / %v", a.tailB, b.tailB)
	}
	if len(a.sites) != len(b.sites) {
		return fmt.Sprintf("%d / %d sites", len(a.sites), len(b.sites))
	}
	norm := func(s scanSite) scanSite {
		s.dead = 0 // (the old sweep has none; a chunk boundary may cut a dead run short)
		for k := range s.win {
			if !s.win[k].hasTgt {
				s.win[k].tgt = 0
			}
		}
		return s
	}
	for i := range a.sites {
		if x, y := norm(a.sites[i]), norm(b.sites[i]); !reflect.DeepEqual(x, y) {
			return fmt.Sprintf("site %d at %#x:\n  old %+v\n  new %+v", i, x.off, x, y)
		}
	}
	return ""
}

// TestScanDifferential: the one-pass sweep (ADR 0027) gives the same sites,
// windows, targets and tail facts as the old sweep over the whole instruction
// list, with many chunks, with chunks that miss their join (every text then goes
// through the serial path), and serially; and splitFSAt finds the same split.
func TestScanDifferential(t *testing.T) {
	defer func(c, h, p int) { scanMinChunk, scanHead = c, h; runtime.GOMAXPROCS(p) }(scanMinChunk, scanHead, runtime.GOMAXPROCS(0))
	configs := []struct {
		name            string
		procs, chunk, h int
	}{
		{"default", runtime.GOMAXPROCS(0), scanMinChunk, scanHead},
		{"many chunks", 8, 4 << 10, 64},
		{"short heads", 8, 4 << 10, 3},
		{"serial", 1, scanMinChunk, scanHead},
	}
	var told, tnew time.Duration
	for name, code := range scanTexts(t) {
		for _, from := range []int{0, 7} {
			for _, wantFS := range []bool{true, false} {
				if !wantFS && from != 0 {
					continue
				}
				runtime.GOMAXPROCS(configs[0].procs)
				t0 := time.Now()
				want := scanTextOld(code, from, wantFS)
				told += time.Since(t0)
				for _, c := range configs {
					runtime.GOMAXPROCS(c.procs)
					scanMinChunk, scanHead = c.chunk, c.h
					t0 := time.Now()
					got := scanText(code, from, wantFS, nil)
					if c.name == "default" {
						tnew += time.Since(t0)
					}
					if d := sameScan(want, got); d != "" {
						t.Fatalf("%s from %d, wantFS %v, %s: %s", name, from, wantFS, c.name, d)
					}
				}
				scanMinChunk, scanHead = configs[0].chunk, configs[0].h
			}
		}
		// Pieces that end inside an instruction, as text mapped in pieces does,
		// decoded from 0 and from 1 (a context prefix: the old call passed a list
		// relative to from; the oracle gets the absolute one, as intended).
		for cut := len(code); cut > len(code)-40 && cut > 1; cut -= 3 {
			piece := code[:cut]
			for _, from := range []int{0, 1} {
				list := decodeAllOld(piece[from:])
				for i := range list {
					list[i].off += from
				}
				if want, got := splitFSAtOld(piece, list, from), splitFSAt(piece, scanText(piece, from, true, nil).end15); want != got {
					t.Fatalf("%s cut at %d from %d: split at %d, want %d", name, cut, from, got, want)
				}
			}
		}
		t.Logf("%s: %d bytes, %d sites", name, len(code), len(scanText(code, 0, true, nil).sites))
	}
	t.Logf("SCAN old %v, new %v (default configuration, all texts)", told, tnew)
}
