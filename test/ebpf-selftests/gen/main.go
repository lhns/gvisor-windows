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
//go:build linux

// Command gen turns the dumper output (test/ebpf-selftests/dump_*.c) into the
// corpus: it replays every case that passes the mechanical exclusions
// against the native kernel from the JSON alone (the record must be
// self-sufficient), lists the cases whose annotation the native kernel does
// not confirm, and adds mutants: one fault each, kept only when the native
// kernel rejects them. Needs root on Linux.
package main

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	. "gvisor.dev/gvisor/pkg/ebpf/verifier/selftest"
)

var (
	outDir   = flag.String("out", "out", "output directory")
	seed     = flag.Int64("seed", 1, "mutation seed")
	ratio    = flag.Float64("ratio", 1.3, "target kept reject / kept accept")
	minRatio = flag.Float64("min-ratio", 1.2, "fail below this ratio")
	rounds   = flag.Int("rounds", 12, "mutation rounds (candidates per parent and operator)")
)

func fatalf(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "gen: "+f+"\n", a...)
	os.Exit(1)
}

func key(c *Case) [32]byte {
	h := sha256.New()
	fmt.Fprintf(h, "%d/%d/%d/%v|", c.ProgType, c.ExpectedAttach, c.ProgFlags, c.Maps)
	h.Write(c.Insns)
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

func main() {
	flag.Parse()
	var cases []Case
	for _, p := range flag.Args() {
		f, err := os.Open(p)
		if err != nil {
			fatalf("%v", err)
		}
		cs, err := Read(f)
		f.Close()
		if err != nil {
			fatalf("%s: %v", p, err)
		}
		cases = append(cases, cs...)
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fatalf("%v", err)
	}

	// Unique IDs, stable order.
	seen := map[string]int{}
	for i := range cases {
		seen[cases[i].ID]++
		if n := seen[cases[i].ID]; n > 1 {
			cases[i].ID = fmt.Sprintf("%s#dup%d", cases[i].ID, n)
		}
	}
	sort.SliceStable(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })

	// Replay: the native verdict of what is in the record.
	var mismatchLog, replayLog strings.Builder
	replayed, replayDiff := 0, 0
	for i := range cases {
		c := &cases[i]
		if c.Native.Verdict != "" {
			c.Expect, c.ExpectSource = c.Native.Verdict, ExpectJudge
		}
		if Prefilter(*c) != "" || c.Native.Verdict == "" {
			continue
		}
		insns, _ := Decode(c.Insns)
		ms, err := newMaps(c.Maps)
		if err != nil {
			fmt.Fprintf(&replayLog, "%s: %v (kept the dumper's verdict)\n", c.ID, err)
			continue
		}
		n := ms.load(c, insns)
		ms.close()
		replayed++
		if n.Verdict != c.Native.Verdict || n.Errno != c.Native.Errno {
			replayDiff++
			d := c.Native
			fmt.Fprintf(&replayLog, "%s: dumper %s/%d, replay %s/%d\n", c.ID, d.Verdict, d.Errno, n.Verdict, n.Errno)
			n.Msg = ""
			c.Native = n
			c.Expect = n.Verdict
		}
	}
	for _, c := range Disagreements(cases) {
		r := Classify(c)
		if r == "" {
			r = "kept"
		}
		fmt.Fprintf(&mismatchLog, "%s: annotation %s, judge %s errno %d (%s): %s\n",
			c.ID, c.Annotation, c.Native.Verdict, c.Native.Errno, r, c.Native.Msg)
	}

	// Mutants.
	base := Tally(cases)
	need := int(*ratio*float64(base.KeptAccept)+0.999) - base.KeptReject
	fmt.Printf("sources: %d kept accept, %d kept reject; %d mutants wanted\n", base.KeptAccept, base.KeptReject, need)
	var parents []Case
	have := map[[32]byte]bool{}
	for i := range cases {
		c := &cases[i]
		have[key(c)] = true
		if Classify(*c) == "" && c.Expect == Accept {
			parents = append(parents, *c)
		}
	}
	perOp := map[string]int{}
	opCap := need/6 + 10
	var mutants []Case
	cnt := map[string]int{}
	for round := 0; round < *rounds && len(mutants) < need; round++ {
		for pi := range parents {
			p := &parents[pi]
			if len(mutants) >= need {
				break
			}
			insns, _ := Decode(p.Insns)
			var ms *maps
			for _, op := range operators {
				if perOp[op.name] >= opCap || len(mutants) >= need {
					continue
				}
				sites := op.sites(insns)
				order := shuffled(*seed, p.ID, op.name, len(sites))
				if round >= len(order) {
					continue
				}
				q := make([]Insn, len(insns))
				copy(q, insns)
				sites[order[round]](q)
				m := *p
				m.Insns = Encode(q)
				m.Runs = nil
				m.Features = nil
				k := key(&m)
				if have[k] {
					continue
				}
				have[k] = true
				if ms == nil {
					var err error
					if ms, err = newMaps(p.Maps); err != nil {
						fatalf("%s: %v", p.ID, err)
					}
				}
				n := ms.load(&m, q)
				if n.Verdict != Reject {
					continue
				}
				cnt[op.name]++
				m.ID = fmt.Sprintf("mutant/%s@%s#%d", p.ID, op.name, cnt[op.name])
				m.Source = SourceMutant
				m.Annotation = ""
				m.Expect, m.ExpectSource = Reject, ExpectJudge
				m.Native = n
				m.Parent, m.Operator = p.ID, op.name
				if r := Classify(m); r != "" {
					continue
				}
				perOp[op.name]++
				mutants = append(mutants, m)
			}
			if ms != nil {
				ms.close()
			}
		}
	}
	sort.SliceStable(mutants, func(i, j int) bool { return mutants[i].ID < mutants[j].ID })
	cases = append(cases, mutants...)

	tally := Tally(cases)
	var rep strings.Builder
	rep.WriteString(tally.String())
	rep.WriteString("\nmutants kept per operator\n")
	var ops []string
	for o := range perOp {
		ops = append(ops, o)
	}
	sort.Strings(ops)
	for _, o := range ops {
		fmt.Fprintf(&rep, "  %-28s %5d\n", o, perOp[o])
	}
	fmt.Fprintf(&rep, "\nreplayed %d cases natively from the records, %d differ from the dumper\n", replayed, replayDiff)
	fmt.Fprintf(&rep, "annotation or table disagrees with the judge: %d cases\n", strings.Count(mismatchLog.String(), "\n"))
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(*outDir, name), []byte(s), 0o644); err != nil {
			fatalf("%v", err)
		}
	}
	write("report.txt", rep.String())
	write("mismatches.txt", mismatchLog.String())
	write("replay.txt", replayLog.String())
	if err := WriteFile(filepath.Join(*outDir, CasesFile), cases); err != nil {
		fatalf("%v", err)
	}
	fmt.Print(rep.String())
	if tally.KeptAccept == 0 || float64(tally.KeptReject) < *minRatio*float64(tally.KeptAccept) {
		fatalf("kept reject %d is below %.2fx kept accept %d", tally.KeptReject, *minRatio, tally.KeptAccept)
	}
}
