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

package nftables

import (
	"fmt"
	"runtime/debug"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/defecttest"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// gotoTo creates an immediate goto operation targeting target.
func gotoTo(t *testing.T, target *Chain) operation {
	t.Helper()
	return mustCreateImmediate(t, linux.NFT_REG_VERDICT, nil /* data */, Verdict{Code: VC(linux.NFT_GOTO), Chain: target})
}

// evalInput evaluates one packet at the IPv4 input hook. A panic fails the test.
func evalInput(t *testing.T, nf *NFTables) (v Verdict, evalErr bool) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panic: %v", r)
		}
	}()
	pkt := makeArbitraryIPv4Packet()
	defer pkt.DecRef()
	v, err := nf.EvaluateHook(stack.IP, stack.NFInput, pkt, nil /* route */, 0 /* outNICID */)
	return v, err != nil
}

func inputBase(t *testing.T, nf *NFTables, tab *Table) *Chain {
	t.Helper()
	return addChainOrFail(t, nf, tab, "base", &BaseChainInfo{BcType: BaseChainTypeFilter, Hook: stack.NFInput, Priority: NewIntPriority(0)})
}

// TestGotoCycleRunTime (ADR 0087 R4): a goto cycle that commit validation would
// refuse (built here through the internal structures) shares the 16-level
// budget at run time: the evaluation errors, which makes the hook drop, and
// counts a defect instead of overflowing the Go stack. On a tree where goto
// does not count, this test overflows the stack (fatal, not recoverable).
func TestGotoCycleRunTime(t *testing.T) {
	// Stops the red run quickly instead of after 1 GB of stack.
	defer debug.SetMaxStack(debug.SetMaxStack(64 << 20))

	// A verdict map whose catch-all element is `goto target`: an empty key
	// backend misses every key, so the lookup always takes the catch-all.
	vmapGoto := func(nf *NFTables, target *Chain) *lookupOp {
		return &lookupOp{
			set: &nftSet{
				name:     "vm",
				flags:    linux.NFT_SET_MAP,
				dataType: linux.NFT_DATA_VERDICT,
				keyLen:   4,
				backend:  nf.newSetMapBackend(4, 0),
				catchAllElem: &nftSetElem{
					data: dataOrVerdict{isVerdict: true, verdict: Verdict{Code: VC(linux.NFT_GOTO), Chain: target}},
				},
			},
			fillData: true,
			dregIdx:  -1,
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, nf *NFTables, tab *Table)
	}{
		{"goto-goto", func(t *testing.T, nf *NFTables, tab *Table) {
			a := addChainOrFail(t, nf, tab, "A", nil /* info */)
			b := addChainOrFail(t, nf, tab, "B", nil /* info */)
			addRuleOrFail(t, a, gotoTo(t, b))
			addRuleOrFail(t, b, gotoTo(t, a))
			addRuleOrFail(t, inputBase(t, nf, tab), gotoTo(t, a))
		}},
		{"vmap-goto", func(t *testing.T, nf *NFTables, tab *Table) {
			a := addChainOrFail(t, nf, tab, "A", nil /* info */)
			b := addChainOrFail(t, nf, tab, "B", nil /* info */)
			addRuleOrFail(t, a, vmapGoto(nf, b))
			addRuleOrFail(t, b, gotoTo(t, a))
			addRuleOrFail(t, inputBase(t, nf, tab), gotoTo(t, a))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nf := newNFTablesStd()
			tab, err := nf.AddTable(stack.IP, "t", false /* errorOnDuplicate */)
			if err != nil {
				t.Fatalf("AddTable: %v", err)
			}
			tc.setup(t, nf, tab)
			var v Verdict
			var gotErr bool
			grew := defecttest.Expect(t, &tcpip.Defects.NFTJumpBudget, func() { v, gotErr = evalInput(t, nf) })
			if !gotErr {
				t.Errorf("evaluation succeeded with verdict %v, want an error (the hook drops on error)", v)
			}
			if grew != 1 {
				t.Errorf("nft_jump_budget defect hit %d times, want 1", grew)
			}
		})
	}
}

// TestMixedChainAtBudget: a 15-deep chain of jumps and gotos, which Linux
// accepts, still runs to its verdict.
func TestMixedChainAtBudget(t *testing.T) {
	nf := newNFTablesStd()
	tab, err := nf.AddTable(stack.IP, "t", false /* errorOnDuplicate */)
	if err != nil {
		t.Fatalf("AddTable: %v", err)
	}
	const depth = nestedJumpLimit - 1
	chains := []*Chain{inputBase(t, nf, tab)}
	for i := 1; i <= depth; i++ {
		chains = append(chains, addChainOrFail(t, nf, tab, fmt.Sprintf("c%d", i), nil /* info */))
	}
	for i := 0; i < depth; i++ {
		if i%2 == 0 {
			addRuleOrFail(t, chains[i], jumpToOrFail(t, chains[i+1]))
		} else {
			addRuleOrFail(t, chains[i], gotoTo(t, chains[i+1]))
		}
	}
	addRuleOrFail(t, chains[depth], mustCreateImmediate(t, linux.NFT_REG_VERDICT, nil /* data */, Verdict{Code: VC(linux.NF_DROP)}))
	if err := nf.CanCommitTables(); err != nil {
		t.Fatalf("CanCommitTables() = %v, want nil", err)
	}
	v, gotErr := evalInput(t, nf)
	if gotErr || v.Code != VC(linux.NF_DROP) {
		t.Errorf("EvaluateHook = %v (error %t), want the last chain's drop", v, gotErr)
	}
}
