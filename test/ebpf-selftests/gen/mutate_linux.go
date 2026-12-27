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

package main

import (
	"hash/fnv"
	"math/rand"

	. "gvisor.dev/gvisor/pkg/ebpf/verifier/selftest"
)

// A mutation operator applies one fault to a copy of an accepted program.
// sites lists the places the fault can go; apply changes the copy there.
type site func(q []Insn)

type operator struct {
	name  string
	sites func(p []Insn) []site
}

const (
	jmpJA  = ClassJMP | OpJA // 0x05
	movImm = ClassALU64 | 0xb0
)

func isJmpClass(c uint8) bool { return c&7 == ClassJMP || c&7 == ClassJMP32 }

// isCond is a conditional jump: JMP/JMP32 other than JA, CALL, EXIT, JCOND.
func isCond(in Insn) bool {
	if !isJmpClass(in.Code) {
		return false
	}
	switch in.Code & 0xf0 {
	case OpJA, OpCALL, OpEXIT, OpJCOND:
		return false
	}
	return true
}

func isMem(in Insn) bool {
	c := in.Code & 7
	return (c == ClassLDX || c == ClassST || c == ClassSTX) && in.Code&0xe0 == 0x60
}

func isCall(in Insn, id int32) bool {
	return in.Code == CodeCall && in.Src == 0 && in.Imm == id
}

// each collects one site per matching instruction.
func each(p []Insn, match func(i int, in Insn) bool, mk func(i int) site) []site {
	var out []site
	Slots(p, func(i int, in Insn) {
		if match(i, in) {
			out = append(out, mk(i))
		}
	})
	return out
}

func set(i int, f func(in *Insn)) site { return func(q []Insn) { f(&q[i]) } }

var nop = Insn{Code: jmpJA}

func memBase(in Insn) uint8 {
	if in.Code&7 == ClassLDX {
		return in.Src
	}
	return in.Dst
}

var flipOp = map[uint8]uint8{
	0x10: 0x50, 0x50: 0x10, // JEQ JNE
	0x20: 0xb0, 0xb0: 0x20, // JGT JLE
	0x30: 0xa0, 0xa0: 0x30, // JGE JLT
	0x60: 0xd0, 0xd0: 0x60, // JSGT JSLE
	0x70: 0xc0, 0xc0: 0x70, // JSGE JSLT
}

func boundCond(in Insn) bool {
	if !isCond(in) || in.Code&0x08 != 0 {
		return false
	}
	_, ok := flipOp[in.Code&0xf0]
	return ok && in.Code&0xf0 != 0x10 && in.Code&0xf0 != 0x50
}

var operators = []operator{
	{"drop-null-check", func(p []Insn) []site {
		var out []site
		Slots(p, func(i int, in Insn) {
			if !isCall(in, 1) && !isCall(in, 131) {
				return
			}
			for j := i + 1; j < len(p) && j <= i+4; j++ {
				c := p[j]
				if isCond(c) && c.Code&0x08 == 0 && c.Imm == 0 && (c.Code&0xf0 == 0x10 || c.Code&0xf0 == 0x50) {
					j := j
					out = append(out, func(q []Insn) {
						if q[j].Code&0xf0 == 0x10 {
							q[j] = nop // JEQ 0: never jump to the null path
						} else {
							q[j] = Insn{Code: jmpJA, Off: q[j].Off}
						}
					})
					return
				}
			}
		})
		return out
	}},
	{"bound-plus-1", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return boundCond(in) },
			func(i int) site { return set(i, func(in *Insn) { in.Imm++ }) })
	}},
	{"bound-minus-1", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return boundCond(in) },
			func(i int) site { return set(i, func(in *Insn) { in.Imm-- }) })
	}},
	{"flip-compare", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return isCond(in) && flipOp[in.Code&0xf0] != 0 },
			func(i int) site {
				return set(i, func(in *Insn) { in.Code = in.Code&^0xf0 | flipOp[in.Code&0xf0] })
			})
	}},
	{"offset-far-up", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return isMem(in) },
			func(i int) site { return set(i, func(in *Insn) { in.Off += 0x2000 }) })
	}},
	{"offset-far-down", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return isMem(in) },
			func(i int) site { return set(i, func(in *Insn) { in.Off -= 0x2000 }) })
	}},
	{"stack-below", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return isMem(in) && memBase(in) == 10 },
			func(i int) site { return set(i, func(in *Insn) { in.Off = -520 }) })
	}},
	{"stack-above", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return isMem(in) && memBase(in) == 10 },
			func(i int) site { return set(i, func(in *Insn) { in.Off = 0 }) })
	}},
	{"access-dw", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return isMem(in) && in.Code&0x18 != 0x18 },
			func(i int) site { return set(i, func(in *Insn) { in.Code |= 0x18 }) })
	}},
	{"access-next-size", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return isMem(in) && in.Code&0x18 != 0x18 },
			func(i int) site {
				return set(i, func(in *Insn) {
					// size bits: W 0x00, H 0x08, B 0x10, DW 0x18
					switch in.Code & 0x18 {
					case 0x10: // B -> H
						in.Code = in.Code&^0x18 | 0x08
					case 0x08: // H -> W
						in.Code &^= 0x18
					default: // W -> DW
						in.Code |= 0x18
					}
				})
			})
	}},
	{"drop-stack-store", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool {
			c := in.Code & 7
			return (c == ClassST || c == ClassSTX) && in.Code&0xe0 == 0x60 && in.Dst == 10
		}, func(i int) site { return func(q []Insn) { q[i] = nop } })
	}},
	{"drop-mov", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool {
			return (in.Code&7 == ClassALU || in.Code&7 == ClassALU64) && in.Code&0xf0 == 0xb0
		}, func(i int) site { return func(q []Insn) { q[i] = nop } })
	}},
	{"drop-ringbuf-release", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return isCall(in, 132) || isCall(in, 133) },
			func(i int) site { return func(q []Insn) { q[i] = Insn{Code: movImm} } })
	}},
	{"write-frame-pointer", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool {
			c := in.Code & 7
			return (c == ClassALU || c == ClassALU64 || (c == ClassLDX && in.Code&0xe0 == 0x60)) && in.Dst < 10
		}, func(i int) site { return set(i, func(in *Insn) { in.Dst = 10 }) })
	}},
	{"load-to-store", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return in.Code&7 == ClassLDX && in.Code&0xe0 == 0x60 },
			func(i int) site {
				return set(i, func(in *Insn) {
					in.Code = in.Code&^7 | ClassSTX
					in.Dst, in.Src = in.Src, in.Dst
				})
			})
	}},
	{"pointer-to-scalar", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return in.Code == ClassALU64|0xb0|0x08 },
			func(i int) site {
				return set(i, func(in *Insn) { *in = Insn{Code: movImm, Dst: in.Dst, Imm: 0x1000} })
			})
	}},
	{"map-pointer-to-scalar", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return in.IsMapLoad() },
			func(i int) site {
				return func(q []Insn) {
					q[i] = Insn{Code: movImm, Dst: q[i].Dst, Imm: 0x1000}
					q[i+1] = nop
				}
			})
	}},
	{"jump-far", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return isJmpClass(in.Code) && (in.Code&0xf0 == OpJA || isCond(in)) },
			func(i int) site { return set(i, func(in *Insn) { in.Off = 0x6000 }) })
	}},
	{"jump-into-ldimm64", func(p []Insn) []site {
		var lds []int
		Slots(p, func(i int, in Insn) {
			if in.IsLDImm64() {
				lds = append(lds, i)
			}
		})
		if len(lds) > 2 {
			lds = lds[:2]
		}
		var out []site
		Slots(p, func(i int, in Insn) {
			if !(isJmpClass(in.Code) && (in.Code&0xf0 == OpJA || isCond(in))) {
				return
			}
			for _, k := range lds {
				i, k := i, k
				out = append(out, func(q []Insn) { q[i].Off = int16(k + 1 - (i + 1)) })
			}
		})
		return out
	}},
	{"drop-exit", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return in.Code == ClassJMP|OpEXIT },
			func(i int) site { return func(q []Insn) { q[i] = Insn{Code: movImm} } })
	}},
	{"bad-dst-register", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool {
			c := in.Code & 7
			return c != ClassJMP && c != ClassJMP32 && !in.IsLDImm64()
		}, func(i int) site { return set(i, func(in *Insn) { in.Dst = 12 }) })
	}},
	{"bad-src-register", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool {
			c := in.Code & 7
			return ((c == ClassALU || c == ClassALU64 || c == ClassJMP32 || (c == ClassJMP && in.Code&0xf0 != OpCALL && in.Code&0xf0 != OpEXIT)) && in.Code&0x08 != 0) ||
				c == ClassLDX || c == ClassSTX
		}, func(i int) site { return set(i, func(in *Insn) { in.Src = 12 }) })
	}},
	{"add-to-mul", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return in.Code&0xf7 == ClassALU64 },
			func(i int) site { return set(i, func(in *Insn) { in.Code |= 0x20 }) })
	}},
	{"ldimm64-pad-reserved", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return in.IsLDImm64() },
			func(i int) site { return func(q []Insn) { q[i+1].Off = 1 } })
	}},
	{"bad-map-fd", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return in.IsMapLoad() },
			func(i int) site { return set(i, func(in *Insn) { in.Imm = 0x7ffffff0 }) })
	}},
	{"reserved-field", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool {
			c := in.Code & 7
			return in.Code == ClassJMP|OpEXIT || ((c == ClassALU || c == ClassALU64) && in.Code&0x08 != 0 && in.Code&0xf0 != OpEND)
		}, func(i int) site { return set(i, func(in *Insn) { in.Imm = 1 }) })
	}},
	{"shift-out-of-range", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool {
			c := in.Code & 7
			op := in.Code & 0xf0
			return (c == ClassALU || c == ClassALU64) && in.Code&0x08 == 0 && (op == 0x60 || op == 0x70 || op == 0xc0)
		}, func(i int) site {
			return set(i, func(in *Insn) {
				if in.Code&7 == ClassALU64 {
					in.Imm = 64
				} else {
					in.Imm = 32
				}
			})
		})
	}},
	{"divide-by-zero", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool {
			c := in.Code & 7
			op := in.Code & 0xf0
			return (c == ClassALU || c == ClassALU64) && in.Code&0x08 == 0 && (op == OpDIV || op == OpMOD) && in.Off == 0
		}, func(i int) site { return set(i, func(in *Insn) { in.Imm = 0 }) })
	}},
	{"bad-byte-swap-size", func(p []Insn) []site {
		return each(p, func(_ int, in Insn) bool { return in.Code&7 == ClassALU && in.Code&0xf0 == OpEND },
			func(i int) site { return set(i, func(in *Insn) { in.Imm = 8 }) })
	}},
}

// shuffled returns the site order for (parent, operator): a function of the
// seed and the names only.
func shuffled(seed int64, parent, op string, n int) []int {
	h := fnv.New64a()
	h.Write([]byte(parent))
	h.Write([]byte{0})
	h.Write([]byte(op))
	r := rand.New(rand.NewSource(seed ^ int64(h.Sum64())))
	return r.Perm(n)
}
