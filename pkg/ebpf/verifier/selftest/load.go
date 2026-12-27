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

package selftest

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
)

// CasesFile is the corpus, JSON lines (one Case each), gzip compressed, in
// the testdata directory of pkg/ebpf/verifier.
const CasesFile = "cases.jsonl.gz"

func sortStrings(s []string) { sort.Strings(s) }

// Dir returns pkg/ebpf/verifier/testdata. Files are read at run time (go:embed
// cannot reach the sibling directory): the path comes from this source file,
// else from the working directory upwards.
func Dir() (string, error) {
	var tries []string
	if _, file, _, ok := runtime.Caller(0); ok {
		tries = append(tries, filepath.Join(filepath.Dir(file), "..", "testdata"))
	}
	if wd, err := os.Getwd(); err == nil {
		for d := wd; ; d = filepath.Dir(d) {
			tries = append(tries, filepath.Join(d, "pkg", "ebpf", "verifier", "testdata"))
			tries = append(tries, filepath.Join(d, "testdata"))
			if filepath.Dir(d) == d {
				break
			}
		}
	}
	for _, d := range tries {
		if _, err := os.Stat(filepath.Join(d, CasesFile)); err == nil {
			return d, nil
		}
	}
	return "", fmt.Errorf("selftest: %s not found (tried %v)", CasesFile, tries)
}

// Load reads the corpus.
func Load() ([]Case, error) {
	dir, err := Dir()
	if err != nil {
		return nil, err
	}
	return ReadFile(filepath.Join(dir, CasesFile))
}

// ReadFile reads a gzip-compressed JSON lines file of cases.
func ReadFile(path string) ([]Case, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	defer zr.Close()
	return Read(zr)
}

// Read decodes JSON lines of cases.
func Read(r io.Reader) ([]Case, error) {
	var cases []Case
	br := bufio.NewReaderSize(r, 1<<20)
	for n := 1; ; n++ {
		line, err := br.ReadBytes('\n')
		if len(line) > 1 {
			var c Case
			if jerr := json.Unmarshal(line, &c); jerr != nil {
				return nil, fmt.Errorf("line %d: %w", n, jerr)
			}
			cases = append(cases, c)
		}
		if err == io.EOF {
			return cases, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// WriteFile writes cases as gzip-compressed JSON lines. The output is a
// function of the cases only (no timestamps: gzip header time is zero).
func WriteFile(path string, cases []Case) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	enc := json.NewEncoder(zw)
	for _, c := range cases {
		if err := enc.Encode(c); err != nil {
			f.Close()
			return err
		}
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
