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

import "gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"

// The flow walker: which instructions of a file's text the guest can reach from the
// addresses where it ran. A packed program (UPX) has no section headers and no
// unwind information, and its stub page holds code and compressed data together; a
// scan of the page finds syscall and %fs look-alikes in the data, and patching them
// breaks the decompression that reads the page. The walker follows direct control
// flow from each entry and tells the patcher which bytes are instructions that can
// run: only those are patched.
//
// From an entry it decodes linearly. A direct jmp ends the path and continues at its
// target; a conditional branch (jcc, loop, jrcxz) continues at both; a call continues
// at its target, and after it only if the callee can reach a ret (else the bytes
// after the call are data: a string, a table). An indirect call falls through; an
// indirect jmp, ret, hlt, ud2, int3 and bytes that do not decode end the path. A path
// never leaves the text. An address that only an indirect jump reaches is not found:
// the debugger's execute breakpoints (dr_windows.go) catch a syscall there.

// walkBudget bounds the instructions one ret-reachability query decodes; past it the
// callee counts as returning (more is reached, never less).
const walkBudget = 1 << 16

type walker struct {
	code  []byte
	lens  []uint8 // lens[o]: the length of the reached instruction at o, 0 if none
	ret   map[int]int8
	cut   bool // the query met a callee still being computed
	left  int  // the budget of the query
	dirty map[int]bool
}

const (
	retYes  = 1
	retNo   = -1
	retBusy = 2
)

func newWalker(code []byte) *walker {
	return &walker{code: code, lens: make([]uint8, len(code)), ret: map[int]int8{}, dirty: map[int]bool{}}
}

// flow is how an instruction continues.
type flow int

const (
	flNext   flow = iota // falls through
	flCond               // falls through and branches to the target
	flJmp                // continues at the target only
	flCall               // calls the target, falls through if it returns
	flStop               // no successor known
	flReturn             // ends a path by returning
)

func flowOf(x ins) flow {
	switch x.op {
	case x86asm.JMP:
		if x.hasTgt {
			return flJmp
		}
		return flStop
	case x86asm.JA, x86asm.JAE, x86asm.JB, x86asm.JBE, x86asm.JE, x86asm.JG, x86asm.JGE, x86asm.JL, x86asm.JLE,
		x86asm.JNE, x86asm.JNO, x86asm.JNP, x86asm.JNS, x86asm.JO, x86asm.JP, x86asm.JS,
		x86asm.JCXZ, x86asm.JECXZ, x86asm.JRCXZ, x86asm.LOOP, x86asm.LOOPE, x86asm.LOOPNE:
		if x.hasTgt {
			return flCond
		}
	case x86asm.CALL:
		if x.hasTgt {
			return flCall
		}
	case x86asm.RET, x86asm.LRET, x86asm.IRET, x86asm.IRETD, x86asm.IRETQ, x86asm.SYSRET:
		return flReturn
	case x86asm.LJMP, x86asm.HLT, x86asm.UD0, x86asm.UD1, x86asm.UD2, x86asm.INT, x86asm.INTO:
		return flStop
	}
	return flNext
}

func (w *walker) in(o int) bool { return o >= 0 && o < len(w.code) }

// reached reports whether an instruction starts at o.
func (w *walker) reached(o int) bool { return w.in(o) && w.lens[o] != 0 }

// covered reports whether o lies inside a reached instruction, its first byte included.
func (w *walker) covered(o int) bool {
	for s := max(o-14, 0); s <= o && s < len(w.code); s++ {
		if n := int(w.lens[s]); n != 0 && s+n > o {
			return true
		}
	}
	return false
}

// walk follows the flow from the entry at o. Instructions already reached are not
// decoded again, so a later entry only explores what is new.
func (w *walker) walk(entry int) {
	work := []int{entry}
	for len(work) > 0 {
		o := work[len(work)-1]
		work = work[:len(work)-1]
	path:
		for w.in(o) && w.lens[o] == 0 {
			x, next, ok := step(w.code, o)
			if !ok {
				break
			}
			w.lens[o] = uint8(x.n)
			w.dirty[o>>12] = true
			switch flowOf(x) {
			case flJmp:
				work = append(work, x.tgt)
				break path
			case flCond:
				work = append(work, x.tgt)
			case flCall:
				work = append(work, x.tgt)
				if w.in(x.tgt) && !w.returns(x.tgt) {
					break path
				}
			case flStop, flReturn:
				break path
			}
			o = next
		}
	}
}

// returns reports whether the code at entry can reach a ret. A callee that is still
// being computed (recursion) counts as not returning; such an answer is not kept.
func (w *walker) returns(entry int) bool {
	if !w.in(entry) {
		return true
	}
	switch w.ret[entry] {
	case retYes:
		return true
	case retNo:
		return false
	case retBusy:
		w.cut = true
		return false
	}
	top := w.left == 0
	if top {
		w.left = walkBudget
	}
	outer := w.cut
	w.cut = false
	w.ret[entry] = retBusy
	found := w.search(entry)
	switch {
	case found:
		w.ret[entry] = retYes
	case !w.cut:
		w.ret[entry] = retNo
	default:
		delete(w.ret, entry)
	}
	w.cut = w.cut || outer
	if top {
		w.left = 0
	}
	return found
}

// search looks for a ret reachable from entry, by the rules of walk.
func (w *walker) search(entry int) bool {
	seen := map[int]bool{}
	work := []int{entry}
	for len(work) > 0 {
		o := work[len(work)-1]
		work = work[:len(work)-1]
	path:
		for w.in(o) && !seen[o] {
			if w.left--; w.left <= 0 {
				return true
			}
			seen[o] = true
			x, next, ok := step(w.code, o)
			if !ok {
				break
			}
			switch flowOf(x) {
			case flReturn:
				return true
			case flJmp:
				work = append(work, x.tgt)
				break path
			case flCond:
				work = append(work, x.tgt)
			case flCall:
				if w.in(x.tgt) && !w.returns(x.tgt) {
					break path
				}
			case flStop:
				break path
			}
			o = next
		}
	}
	return false
}

// takeDirty returns the 4 KiB pages (offset >> 12) that got new instructions since
// the last call.
func (w *walker) takeDirty() []int {
	var out []int
	for p := range w.dirty {
		out = append(out, p)
	}
	clear(w.dirty)
	return out
}

// span is the range [lo,hi) of offsets.
type span struct{ lo, hi int }

// runs returns the reached instructions that start in [lo,hi), merged where one ends
// where the next begins, as ranges relative to lo. The last one is cut at hi. (An
// instruction that starts below lo and ends inside is not in them: its bytes are
// not code the decoder can start on.)
func (w *walker) runs(lo, hi int) []span {
	var out []span
	for o := max(lo, 0); o < hi && o < len(w.code); o++ {
		n := int(w.lens[o])
		if n == 0 {
			continue
		}
		end := min(o+n, hi)
		if k := len(out) - 1; k >= 0 && out[k].hi == o-lo {
			out[k].hi = end - lo
		} else {
			out = append(out, span{o - lo, end - lo})
		}
		o += n - 1
	}
	return out
}
