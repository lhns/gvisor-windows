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

// The causes of a mismatch. The others of known_failures.txt (needs-stage4,
// needs-btf, jit-stack-limit) are verdicts the verifier gives for a reason
// that is known: they have an errno.
const (
	causeLoops = "needs-loops" // stage 3
	causeOther = "mismatch"    // not yet explained: a bug or stage 4
)

func errnoOf(err error) int {
	var le *gerrors.Error
	if errors.As(err, &le) {
		return int(le.Errno())
	}
	return -1
}

// runCase verifies c as the judge loaded it.
var diagLog string
var diagNames = []string{"cond_of_low_half", "cond_of_low_half_bad", "cond_then_zero_bad", "flag_for_no", "flag_moves", "flag_next_block", "flag_twice", "one_of_two", "ret_and_range", "two_numbers", "spill_join_with_multi_off", "pkt_len_and_kind", "pkt_of_ctx_in_struct", "phis_not_linked_on_one_of_three_edges", "ptr_at_one_of_two_offsets", "pkt_data_bad_access_2_2", "pkt_end_bad_access_2_1", "ARG_CONST_ALLOC_SIZE_OR_ZERO#6"}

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
		ProgFlags:      c.ProgFlags,
		MapByFD: func(fd int32) (maps.Map, error) {
			if fd < 0 || int(fd) >= len(ms) {
				return nil, linuxerr.EBADF
			}
			return ms[fd], nil
		},
	}
	diag := false
	for _, n := range diagNames {
		diag = diag || strings.Contains(c.ID, n)
	}
	if diag {
		req.LogLevel, req.LogSize = 2, 1<<22
	}
	_, lg, err := Verify(req)
	diagLog = ""
	if diag {
		diagLog = string(lg)
	}
	switch {
	case err == nil:
		return selftest.Accept, 0, "", nil
	case errors.Is(err, ErrLoopsNotImplemented):
		return selftest.Reject, -1, causeLoops, err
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
			t.Errorf("DIAG-matches\t%s", c.ID)
			t.Errorf("KFL\t%s\tnow matches, remove it from known_failures.txt", c.ID)
		case match:
			matched++
		case !isKnown:
			// One line per case: "KFL <id> <cause>" is the line to add.
			t.Errorf("KFL\t%s\t%s\twant %s/%d got %s/%d: %v", c.ID, cause, c.Expect, c.Native.Errno, verdict, errno, verr)
		default:
			if diagLog != "" {
				t.Errorf("DIAG\t%s\t%s\twant %s/%d msg %q got %s/%d: %v\n%s", c.ID, listed, c.Expect, c.Native.Errno, c.Native.Msg, verdict, errno, verr, diagLog)
			}
			byCause[listed]++
			// needs-loops is exact; the others (the verifier gives an
			// errno) are explained by hand.
			if (listed == causeLoops && cause != causeLoops) ||
				(listed != causeLoops && cause != causeOther) {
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
