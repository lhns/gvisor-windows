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

import "io"

// Probe (probe-m6-bcount, never merge): the FDEs of fdeRanges one by one, unmerged.
var probeFDEs *[]Range

// ProbeFDEList returns the file range of every FDE of r's .eh_frame_hdr table, in
// table order, without a read cap, or nil and why.
func ProbeFDEList(r io.ReaderAt, size int64) ([]Range, string) {
	f := &file{r: r, size: uint64(size)}
	if !f.readHeaders() {
		return nil, "headers"
	}
	for i := range f.segs {
		if f.segs[i].typ == ptEHFrame && f.segs[i].filesz >= 12 {
			var out []Range
			probeFDEs = &out
			_, why := f.fdeRanges(&f.segs[i], &chunks{f: f, m: map[uint64][]byte{}, limit: 1 << 40})
			probeFDEs = nil
			if why != "" {
				return out, why
			}
			return out, ""
		}
	}
	return nil, "no eh_frame_hdr"
}
