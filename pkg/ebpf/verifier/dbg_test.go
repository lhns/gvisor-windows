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

import (
	"encoding/hex"
	"testing"
)

func TestDbgTmp(t *testing.T) {
	in, _ := hex.DecodeString("000098010004300002000000b706000000000000636af8ff00000000bfa200000000000007020000f8ffffff18110000000000000000000000000000850000000100000061000000000000000706000001000000a506f7ff02000000b7000000000000009500000000000000")
	req, _, _, ok := fuzzDecode(in)
	if !ok {
		t.Fatal("decode")
	}
	req.LogLevel, req.LogSize = 2, 1<<20
	res, log, err := Verify(req)
	t.Errorf("DBG1 err=%v res=%v\n%s", err, res != nil, log)
	req2 := &Request{Type: 1, Insns: countUp(10), LogLevel: 2, LogSize: 1 << 20}
	_ = req2
	v := verifyOpts(countUp(10), testOpts{peel: 20})
	t.Errorf("DBG2 %v", v.err)
	req3 := &Request{Type: 1, Insns: countUp(10), LogLevel: 2, LogSize: 1 << 20}
	_, l3, e3 := verifyWith(req3, testOpts{peel: 20})
	t.Errorf("DBG3 err=%v\n%s", e3, l3)
}
