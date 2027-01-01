// Probe (probe-m6-ddover, never merge): runs elfdata.DebugGaps on every ELF file
// under -root, with the pre-filter on and off, and reports the files rejected for
// overlapping symbols with the kinds of their collisions.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"gvisor.dev/gvisor/pkg/sentry/mm/elfdata"
)

type kinds map[string]int

func classify(prev, s elfdata.ProbeSym) string {
	switch {
	case prev.Start == s.Start && prev.End == s.End:
		return "exact alias"
	case prev.Sec != s.Sec:
		return "different sections"
	case s.Start >= prev.Start && s.End <= prev.End:
		if s.Start == prev.Start {
			return "same start, shorter"
		}
		return "one inside another"
	default:
		return "partial overlap"
	}
}

func main() {
	root := flag.String("root", ".", "root of the extracted image")
	flag.Parse()
	var files []string
	filepath.WalkDir(*root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			files = append(files, p)
		}
		return nil
	})
	sort.Strings(files)
	var tWith, tWithout time.Duration
	nELF, nGap := 0, 0
	total := kinds{}
	counters := kinds{} // the pre-filter pass only
	filesByKind := kinds{}
	var perFile []string
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil || len(b) < 64 || !bytes.HasPrefix(b, []byte("\x7fELF")) {
			continue
		}
		nELF++
		before := elfdata.ProbeRefusals()
		t := time.Now()
		gaps, _ := elfdata.ProbeDebugGaps(b, true)
		tWith += time.Since(t)
		for k, v := range elfdata.ProbeRefusals() {
			counters[k] += int(v - before[k])
		}
		t = time.Now()
		_, syms := elfdata.ProbeDebugGaps(b, false)
		tWithout += time.Since(t)
		if gaps != nil {
			nGap++
		}
		if syms == nil {
			continue
		}
		rel, _ := filepath.Rel(*root, p)
		fk := kinds{}
		var pairs []string
		maxI := 0
		for i := 1; i < len(syms); i++ {
			if syms[i].Start < syms[maxI].End {
				k := classify(syms[maxI], syms[i])
				fk[k]++
				total[k]++
				if len(pairs) < 5 {
					a, c := syms[maxI], syms[i]
					pairs = append(pairs, fmt.Sprintf("    %s: %s [%#x+%d] vs %s [%#x+%d]", k, a.Name, a.Value, a.End-a.Start, c.Name, c.Value, c.End-c.Start))
				}
			}
			if syms[i].End > syms[maxI].End {
				maxI = i
			}
		}
		for k := range fk {
			filesByKind[k]++
		}
		perFile = append(perFile, fmt.Sprintf("%s: %d symbols, %v\n%s", rel, len(syms), fk, joinLines(pairs)))
	}
	fmt.Printf("ELF files %d, with a gap result %d\n", nELF, nGap)
	fmt.Printf("DebugGaps total time: with pre-filter %v, without %v\n", tWith, tWithout)
	fmt.Printf("counters: %v\n", counters)
	fmt.Printf("overlap files %d; colliding pairs by kind: %v; files with each kind: %v\n", len(perFile), total, filesByKind)
	fmt.Println("== per file")
	for _, s := range perFile {
		fmt.Println(s)
	}
}

func joinLines(l []string) string {
	var b bytes.Buffer
	for _, s := range l {
		b.WriteString(s + "\n")
	}
	return b.String()
}
