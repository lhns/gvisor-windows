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

package verifier

// TestSelftests runs the labelled corpus (selftest.Load) through Verify and
// compares verdict and errno with the judge (the a79543c1 kernel). The cases
// that do not match yet are in testdata/known_failures.txt, "<id>\t<cause>"
// per line: the list only shrinks. The test fails on a mismatch that is not
// listed and on a listed case that now matches.

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
	"gvisor.dev/gvisor/pkg/ebpf/internal/testonly"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/ebpf/verifier/selftest"
	gerrors "gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// The cause of a mismatch that runCase reports. The causes of
// known_failures.txt (needs-stage4:<what>, needs-btf, jit-stack-limit) are
// explained by hand: the verifier gives a verdict and an errno for each.
const causeOther = "mismatch"

func errnoOf(err error) int {
	var le *gerrors.Error
	if errors.As(err, &le) {
		return int(le.Errno())
	}
	return -1
}

// runCase verifies c as the judge loaded it.
func runCase(c selftest.Case) (verdict string, errno int, cause string, err error) {
	defer func() {
		if r := recover(); r != nil {
			verdict, errno, cause, err = selftest.Reject, -1, causeOther, fmt.Errorf("panic: %v", r)
		}
	}()
	slots, derr := selftest.Decode(c.Insns)
	if derr != nil {
		return "", 0, causeOther, derr
	}
	insns := make([]linux.EBPFInstruction, len(slots))
	for i, s := range slots {
		insns[i] = linux.EBPFInstruction{Code: s.Code, Registers: s.Dst | s.Src<<4, Offset: s.Off, Immediate: s.Imm}
	}
	ms := make([]maps.Map, len(c.Maps))
	for i, m := range c.Maps {
		ms[i] = &testMap{spec: maps.Spec{Type: linux.BPFMapType(m.Type), KeySize: m.KeySize,
			ValueSize: m.ValueSize, MaxEntries: m.MaxEntries, Flags: m.Flags}}
	}
	req := &Request{
		Type:           linux.BPFProgramType(c.ProgType),
		ExpectedAttach: linux.BPFAttachType(c.ExpectedAttach),
		Insns:          insns,
		GPL:            true,
		LogLevel:       2,
		LogSize:        1 << 22,
		ProgFlags:      c.ProgFlags,
		MapByFD: func(fd int32) (maps.Map, error) {
			if fd < 0 || int(fd) >= len(ms) {
				return nil, linuxerr.EBADF
			}
			return ms[fd], nil
		},
	}
	_, buf, err := Verify(req)
	switch {
	case err == nil:
		return selftest.Accept, 0, "", nil
	}
	if diagIDs[c.ID] {
		err = fmt.Errorf("%w | %s", err, strings.ReplaceAll(string(buf), "\n", " / "))
	}
	return selftest.Reject, errnoOf(err), causeOther, err
}

func readKnownFailures(t *testing.T, dir string) map[string]string {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "known_failures.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	known := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, cause, _ := strings.Cut(line, "\t")
		known[id] = cause
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return known
}

func TestSelftests(t *testing.T) {
	t.Cleanup(helpers.RegisterTestProtos(testonly.Token{}))
	cases, err := selftest.Load()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := selftest.Dir()
	if err != nil {
		t.Fatal(err)
	}
	known := readKnownFailures(t, dir)
	seen := map[string]bool{}
	kept, matched := 0, 0
	byCause := map[string]int{}
	for _, c := range cases {
		if selftest.Classify(c) != "" {
			continue
		}
		kept++
		verdict, errno, cause, verr := runCase(c)
		match := verdict == c.Expect && (verdict == selftest.Accept || errno == c.Native.Errno)
		listed, isKnown := known[c.ID]
		seen[c.ID] = true
		switch {
		case match && isKnown:
			t.Errorf("KFL\t%s\tnow matches, remove it from known_failures.txt", c.ID)
		case match:
			matched++
		case !isKnown:
			// One line per case: "KFL <id> <cause>" is the line to add.
			t.Errorf("KFL\t%s\t%s\twant %s/%d got %s/%d: %v", c.ID, cause, c.Expect, c.Native.Errno, verdict, errno, verr)
		default:
			byCause[listed]++
			if diagIDs[c.ID] {
				t.Errorf("KFD\t%s\t%v", c.ID, verr)
			}
			t.Logf("KFK\t%s\t%s\twant %s/%d got %s/%d: %v", c.ID, listed, c.Expect, c.Native.Errno, verdict, errno, verr)
			if cause != causeOther {
				t.Errorf("KFC\t%s\tlisted as %q, now %q: %v", c.ID, listed, cause, verr)
			}
		}
	}
	var stale []string
	for id := range known {
		if !seen[id] {
			stale = append(stale, id)
		}
	}
	sort.Strings(stale)
	for _, id := range stale {
		t.Errorf("KFS\t%s\tlisted but not a kept case", id)
	}
	t.Logf("kept %d, matching %d, known failures %d %v", kept, matched, len(known), byCause)
}

// TEMPORARY diagnostics.
var diagIDs = map[string]bool{
	"progs/verifier_spill_fill.c:spill_8bit_of_8bit_ok":                      true,
	"progs/verifier_spill_fill.c:fill_32bit_after_spill_64bit_preserve_id":   true,
	"progs/verifier_trip_count.c:conditional_assignment_on_second_iteration": true,
	"progs/verifier_trip_count.c:sum_with_product_that_wraps_above":          true,
	"progs/verifier_linked_scalars.c:scalars_neg_alu32_add":                  true,
	"progs/verifier_equations.c:int_goes_to_zero":                            true,
	"progs/verifier_equations.c:copies_in_control_deps_bad":                  true,
}
