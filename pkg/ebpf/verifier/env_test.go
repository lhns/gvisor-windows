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
	"bytes"
	"errors"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// A small assembler for the tests.

type insn = linux.EBPFInstruction

func raw(code uint8, dst, src uint8, off int16, imm int32) insn {
	return insn{Code: code, Registers: dst | src<<4, Offset: off, Immediate: imm}
}

func movImm(dst uint8, imm int32) insn { return raw(ebpf.ClassALU64|ebpf.OpMOV, dst, 0, 0, imm) }
func movReg(dst, src uint8) insn       { return raw(ebpf.ClassALU64|ebpf.OpMOV|ebpf.SrcX, dst, src, 0, 0) }
func addImm(dst uint8, imm int32) insn { return raw(ebpf.ClassALU64|ebpf.OpADD, dst, 0, 0, imm) }
func exit() insn                       { return raw(ebpf.ClassJMP|ebpf.OpEXIT, 0, 0, 0, 0) }
func ja(off int16) insn                { return raw(ebpf.ClassJMP|ebpf.OpJA, 0, 0, off, 0) }
func jImm(op uint8, dst uint8, imm int32, off int16) insn {
	return raw(ebpf.ClassJMP|op, dst, 0, off, imm)
}
func call(id int32) insn { return raw(ebpf.ClassJMP|ebpf.OpCALL, 0, 0, 0, id) }

// ldimm64 is the two slots of an LD_IMM64.
func ldimm64(dst, src uint8, imm uint64) []insn {
	return []insn{
		raw(ebpf.ClassLD|ebpf.ModeIMM|ebpf.SizeDW, dst, src, 0, int32(uint32(imm))),
		raw(0, 0, 0, 0, int32(imm>>32)),
	}
}

func prog(parts ...any) []insn {
	var out []insn
	for _, p := range parts {
		switch v := p.(type) {
		case insn:
			out = append(out, v)
		case []insn:
			out = append(out, v...)
		}
	}
	return out
}

// fakeMap is the part of maps.Map the verifier looks at.
type fakeMap struct {
	maps.Map
	spec maps.Spec
}

func (m *fakeMap) Spec() maps.Spec { return m.spec }

func arrayMap(valueSize, entries uint32) *fakeMap {
	return &fakeMap{spec: maps.Spec{Type: linux.BPF_MAP_TYPE_ARRAY, KeySize: 4, ValueSize: valueSize, MaxEntries: entries}}
}

type result struct {
	err error
	log string
	env *env
}

// runWith verifies insns as a SOCKET_FILTER with the given maps by fd.
func runWith(t *testing.T, insns []insn, byFD map[int32]maps.Map, level, size uint32) result {
	t.Helper()
	req := &Request{
		Type:  linux.BPF_PROG_TYPE_SOCKET_FILTER,
		Insns: insns,
		MapByFD: func(fd int32) (maps.Map, error) {
			if m, ok := byFD[fd]; ok {
				return m, nil
			}
			return nil, linuxerr.EBADF
		},
		LogLevel: level,
		LogSize:  size,
	}
	l, err := newLog(level, size)
	if err != nil {
		t.Fatalf("newLog: %v", err)
	}
	e := &env{req: req, log: l, raw: insns}
	ret := e.checkStructure()
	buf, lerr := l.finalize()
	if lerr != nil {
		ret = lerr
	}
	return result{ret, string(buf), e}
}

func run(t *testing.T, insns []insn) result { return runWith(t, insns, nil, 1, 1<<16) }

// wantErr checks the errno (nil: the program passes every check of stage 1)
// and, if given, a log substring.
func (r result) wantErr(t *testing.T, want error, logHas string) {
	t.Helper()
	if want == nil {
		if r.err != nil {
			t.Errorf("error = %v, want none (log %q)", r.err, r.log)
		}
	} else if !errors.Is(r.err, want) && r.err != want {
		t.Errorf("error = %v, want %v (log %q)", r.err, want, r.log)
	}
	if logHas != "" && !strings.Contains(r.log, logHas) {
		t.Errorf("log %q does not contain %q", r.log, logHas)
	}
}

func TestStructuralAccept(t *testing.T) {
	m := arrayMap(16, 1)
	cases := map[string][]insn{
		"mov exit":    prog(movImm(0, 0), exit()),
		"forward jmp": prog(movImm(0, 0), jImm(ebpf.OpJEQ, 0, 0, 1), movImm(0, 1), exit()),
		"ja":          prog(movImm(0, 0), jImm(ebpf.OpJNE, 0, 5, 1), ja(1), movImm(0, 1), exit()),
		// A back-edge: allowed for a privileged load.
		"loop":  prog(movImm(0, 0), addImm(0, 1), jImm(ebpf.OpJLT, 0, 10, -2), exit()),
		"ld64":  prog(ldimm64(0, 0, 0x1122334455667788), exit()),
		"call":  prog(movImm(1, 0), call(7), exit()),
		"map":   prog(ldimm64(1, ebpf.PseudoMapFD, 3), movImm(0, 0), exit()),
		"value": prog(ldimm64(1, ebpf.PseudoMapValue, 3), movImm(0, 0), exit()),
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			runWith(t, p, map[int32]maps.Map{3: m}, 1, 4096).wantErr(t, nil, "")
		})
	}
}

func TestStructuralReject(t *testing.T) {
	ld := ldimm64(0, 0, 1)
	cases := []struct {
		name string
		p    []insn
		log  string
	}{
		{"empty", nil, ""},
		{"last is ldimm64", prog(movImm(0, 0), ld[:1]), "invalid bpf_ld_imm64 insn"},
		{"ldimm64 second slot code", prog([]insn{ld[0], raw(1, 0, 0, 0, 0)}, exit()), "invalid bpf_ld_imm64 insn"},
		{"ldimm64 second slot dst", prog([]insn{ld[0], raw(0, 1, 0, 0, 0)}, exit()), "invalid bpf_ld_imm64 insn"},
		{"ldimm64 second slot off", prog([]insn{ld[0], raw(0, 0, 0, 1, 0)}, exit()), "invalid bpf_ld_imm64 insn"},
		{"ldimm64 off", prog([]insn{raw(ebpf.ClassLD|ebpf.ModeIMM|ebpf.SizeDW, 0, 0, 1, 0), ld[1]}, exit()), "BPF_LD_IMM64 uses reserved fields"},
		{"ldimm64 bad pseudo", prog(ldimm64(0, 9, 1), exit()), "unrecognized bpf_ld_imm64 insn"},
		{"ldimm64 mapfd second imm", prog(ldimm64(0, ebpf.PseudoMapFD, 1<<32|3), exit()), "unrecognized bpf_ld_imm64 insn"},
		{"ldimm64 btf id", prog(ldimm64(0, ebpf.PseudoBTFID, 1), exit()), "BTF"},
		{"ldimm64 func", prog(ldimm64(0, ebpf.PseudoFunc, 1), exit()), "bpf-to-bpf"},

		{"pseudo call", prog(raw(ebpf.ClassJMP|ebpf.OpCALL, 0, ebpf.PseudoCall, 0, 1), movImm(0, 0), exit()), "bpf-to-bpf"},
		{"kfunc call", prog(raw(ebpf.ClassJMP|ebpf.OpCALL, 0, ebpf.PseudoKfuncCall, 0, 1), movImm(0, 0), exit()), "kfunc"},
		{"dst r11", prog(movImm(11, 0), exit()), "R11 is invalid"},
		{"src r12", prog(raw(ebpf.ClassALU64|ebpf.OpMOV|ebpf.SrcX, 0, 12, 0, 0), exit()), "R12 is invalid"},
		{"unknown alu op", prog(raw(ebpf.ClassALU64|0xe0, 0, 0, 0, 0), exit()), "unknown opcode e7"},
		{"unknown class op", prog(raw(0x08|ebpf.ClassLD, 0, 0, 0, 0), exit()), "unknown opcode"},
		// cpu v4 and friends, EINVAL by decision.
		{"movsx", prog(raw(ebpf.ClassALU64|ebpf.OpMOV|ebpf.SrcX, 0, 1, 8, 0), exit()), "BPF_MOV uses reserved fields"},
		{"alu32 movsx", prog(raw(ebpf.ClassALU|ebpf.OpMOV|ebpf.SrcX, 0, 1, 16, 0), exit()), "BPF_MOV uses reserved fields"},
		{"sdiv", prog(raw(ebpf.ClassALU64|ebpf.OpDIV|ebpf.SrcX, 0, 1, 1, 0), exit()), "BPF_ALU uses reserved fields"},
		{"smod", prog(raw(ebpf.ClassALU|ebpf.OpMOD, 0, 0, 1, 3), exit()), "BPF_ALU uses reserved fields"},
		{"bswap", prog(raw(ebpf.ClassALU64|ebpf.OpEND, 0, 0, 0, 16), exit()), "unknown opcode"},
		{"ldx memsx", prog(raw(ebpf.ClassLDX|ebpf.ModeMEMSX|ebpf.SizeW, 0, 10, -4, 0), exit()), "unknown opcode"},
		{"gotol", prog(raw(ebpf.ClassJMP32|ebpf.OpJA, 0, 0, 0, 0), exit()), "unknown opcode"},
		{"may_goto", prog(raw(ebpf.ClassJMP|0xe0, 0, 0, 1, 0), movImm(0, 0), exit()), "unknown opcode"},
		{"gotox", prog(raw(ebpf.ClassJMP|ebpf.OpJA|ebpf.SrcX, 0, 0, 0, 0), exit()), "unknown opcode"},
		{"callx", prog(raw(ebpf.ClassJMP|ebpf.OpCALL|ebpf.SrcX, 0, 0, 0, 0), exit()), "unknown opcode"},
		{"ld abs dw", prog(raw(ebpf.ClassLD|ebpf.ModeABS|ebpf.SizeDW, 0, 0, 0, 0), exit()), "unknown opcode"},
		// Reserved fields.
		{"alu k with src", prog(raw(ebpf.ClassALU64|ebpf.OpADD, 0, 1, 0, 1), exit()), "BPF_ALU uses reserved fields"},
		{"alu x with imm", prog(raw(ebpf.ClassALU64|ebpf.OpADD|ebpf.SrcX, 0, 1, 0, 1), exit()), "BPF_ALU uses reserved fields"},
		{"alu off", prog(raw(ebpf.ClassALU64|ebpf.OpADD, 0, 0, 3, 1), exit()), "BPF_ALU uses reserved fields"},
		{"mov x imm", prog(raw(ebpf.ClassALU64|ebpf.OpMOV|ebpf.SrcX, 0, 1, 0, 5), exit()), "BPF_MOV uses reserved fields"},
		{"mov k src", prog(raw(ebpf.ClassALU64|ebpf.OpMOV, 0, 1, 0, 5), exit()), "BPF_MOV uses reserved fields"},
		{"neg imm", prog(raw(ebpf.ClassALU64|ebpf.OpNEG, 0, 0, 0, 1), exit()), "BPF_NEG uses reserved fields"},
		{"neg x", prog(raw(ebpf.ClassALU64|ebpf.OpNEG|ebpf.SrcX, 0, 0, 0, 0), exit()), "unknown opcode"},
		{"end bad size", prog(raw(ebpf.ClassALU|ebpf.OpEND, 0, 0, 0, 8), exit()), "BPF_END uses reserved fields"},
		{"jmp k with src", prog(raw(ebpf.ClassJMP|ebpf.OpJEQ, 0, 1, 0, 0), exit()), "BPF_JMP/JMP32 uses reserved fields"},
		{"jmp x with imm", prog(raw(ebpf.ClassJMP|ebpf.OpJEQ|ebpf.SrcX, 0, 1, 0, 1), exit()), "BPF_JMP/JMP32 uses reserved fields"},
		{"call with off", prog(raw(ebpf.ClassJMP|ebpf.OpCALL, 0, 0, 1, 1), exit()), "BPF_CALL uses reserved fields"},
		{"call with dst", prog(raw(ebpf.ClassJMP|ebpf.OpCALL, 1, 0, 0, 1), exit()), "BPF_CALL uses reserved fields"},
		{"call bad src", prog(raw(ebpf.ClassJMP|ebpf.OpCALL, 0, 3, 0, 1), exit()), "BPF_CALL uses reserved fields"},
		{"exit imm", prog(raw(ebpf.ClassJMP|ebpf.OpEXIT, 0, 0, 0, 1)), "BPF_EXIT uses reserved fields"},
		{"exit src", prog(raw(ebpf.ClassJMP|ebpf.OpEXIT, 0, 1, 0, 0)), "BPF_EXIT uses reserved fields"},
		{"ja imm", prog(raw(ebpf.ClassJMP|ebpf.OpJA, 0, 0, 0, 1), exit()), "BPF_JA uses reserved fields"},
		{"ja dst", prog(raw(ebpf.ClassJMP|ebpf.OpJA, 1, 0, 0, 0), exit()), "BPF_JA uses reserved fields"},
		{"st src", prog(raw(ebpf.ClassST|ebpf.ModeMEM|ebpf.SizeW, 10, 1, -4, 0), exit()), "BPF_ST uses reserved fields"},
		{"ldx imm", prog(raw(ebpf.ClassLDX|ebpf.ModeMEM|ebpf.SizeW, 0, 10, -4, 1), exit()), "BPF_LDX uses reserved fields"},
		{"stx imm", prog(raw(ebpf.ClassSTX|ebpf.ModeMEM|ebpf.SizeW, 10, 1, -4, 1), exit()), "BPF_STX uses reserved fields"},
		{"ld abs dst", prog(raw(ebpf.ClassLD|ebpf.ModeABS|ebpf.SizeW, 1, 0, 0, 0), exit()), "BPF_LD_[ABS|IND] uses reserved fields"},
		{"ld abs src", prog(raw(ebpf.ClassLD|ebpf.ModeABS|ebpf.SizeW, 0, 1, 0, 0), exit()), "BPF_LD_[ABS|IND] uses reserved fields"},
		{"ld ind off", prog(raw(ebpf.ClassLD|ebpf.ModeIND|ebpf.SizeW, 0, 1, 4, 0), exit()), "BPF_LD_[ABS|IND] uses reserved fields"},
		// Structure.
		{"jump out forward", prog(movImm(0, 0), ja(5), exit()), "jump out of range from insn 1 to 7"},
		{"jump out back", prog(movImm(0, 0), jImm(ebpf.OpJEQ, 0, 0, -9), exit()), "jump out of range from insn 1 to -7"},
		{"last not exit", prog(movImm(0, 0), movImm(0, 1)), "last insn is not an exit or jmp"},
		{"unreachable", prog(movImm(0, 0), exit(), movImm(0, 1), exit()), "unreachable insn 2"},
		{"unreachable after ja", prog(ja(1), movImm(0, 0), exit()), "unreachable insn 1"},
		{"into ldimm64", prog(movImm(0, 0), jImm(ebpf.OpJEQ, 0, 0, 1), ldimm64(1, 0, 5), exit()), "jump into the middle of ldimm64 insn 2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			run(t, c.p).wantErr(t, linuxerr.EINVAL, c.log)
		})
	}
}

func TestMapResolution(t *testing.T) {
	a, b := arrayMap(16, 1), arrayMap(8, 4)
	byFD := map[int32]maps.Map{3: a, 4: b, 5: a}
	// The same map under two fds and twice under one: deduplicated, in order
	// of first appearance; the resolve call happens once per instruction.
	calls := 0
	insns := prog(
		ldimm64(1, ebpf.PseudoMapFD, 4),
		ldimm64(1, ebpf.PseudoMapFD, 3),
		ldimm64(1, ebpf.PseudoMapValue, 5),
		ldimm64(1, ebpf.PseudoMapFD, 4),
		movImm(0, 0), exit())
	l, _ := newLog(1, 4096)
	e := &env{log: l, raw: insns, req: &Request{MapByFD: func(fd int32) (maps.Map, error) {
		calls++
		return byFD[fd], nil
	}}}
	if err := e.checkStructure(); err != nil {
		t.Fatalf("check: %v (%s)", err, l.buf)
	}
	if calls != 4 {
		t.Errorf("MapByFD called %d times, want 4", calls)
	}
	if len(e.maps) != 2 || e.maps[0] != maps.Map(b) || e.maps[1] != maps.Map(a) {
		t.Errorf("used maps = %v", e.maps)
	}
	want := map[int]uint16{0: 1, 2: 2, 4: 2, 6: 1}
	for i, idx := range want {
		if e.mapIdx[i] != idx {
			t.Errorf("mapIdx[%d] = %d, want %d", i, e.mapIdx[i], idx)
		}
	}
}

func TestMapErrors(t *testing.T) {
	hash := &fakeMap{spec: maps.Spec{Type: linux.BPF_MAP_TYPE_HASH, KeySize: 4, ValueSize: 8, MaxEntries: 8}}
	percpu := &fakeMap{spec: maps.Spec{Type: linux.BPF_MAP_TYPE_PERCPU_ARRAY, KeySize: 4, ValueSize: 8, MaxEntries: 1}}
	byFD := map[int32]maps.Map{1: arrayMap(16, 1), 2: arrayMap(16, 2), 3: hash, 4: percpu}
	value := func(fd, off uint64) []insn {
		return prog(ldimm64(1, ebpf.PseudoMapValue, fd|off<<32), movImm(0, 0), exit())
	}
	cases := []struct {
		name string
		p    []insn
		want error
		log  string
	}{
		{"bad fd", prog(ldimm64(1, ebpf.PseudoMapFD, 9), movImm(0, 0), exit()), linuxerr.EBADF, "fd 9 is not pointing to valid bpf_map"},
		{"value off ok", value(1, 15), nil, ""},
		{"value off too big", value(1, 16), linuxerr.EINVAL, "invalid access to map value pointer, value_size=16 off=16"},
		{"value many entries", value(2, 0), linuxerr.ENOTSUPP, "invalid access to map value pointer"},
		{"value hash", value(3, 0), linuxerr.EINVAL, "no direct value access support for this map type"},
		{"value percpu", value(4, 0), linuxerr.EOPNOTSUPP, "invalid access"},
		{"map idx", prog(ldimm64(0, ebpf.PseudoMapIdx, 0), exit()), linuxerr.EPROTO, "fd_idx"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			runWith(t, c.p, byFD, 1, 4096).wantErr(t, c.want, c.log)
		})
	}
	// A map the program never reaches is still resolved (and so is held by
	// the caller): the rejection for the unreachable instruction comes after.
	calls := 0
	insns := prog(movImm(0, 0), exit(), ldimm64(1, ebpf.PseudoMapFD, 1), exit())
	l, _ := newLog(1, 4096)
	e := &env{log: l, raw: insns, req: &Request{MapByFD: func(int32) (maps.Map, error) {
		calls++
		return arrayMap(4, 1), nil
	}}}
	if err := e.check(); err != linuxerr.EINVAL || calls != 1 {
		t.Errorf("unreachable map load: err %v, calls %d (%s)", err, calls, l.buf)
	}
}

func TestLog(t *testing.T) {
	bad := prog(movImm(0, 0), ja(5), exit()) // "jump out of range from insn 1 to 7\n"
	msg := "jump out of range from insn 1 to 7\n"

	// Level 1 with room: the message.
	if r := runWith(t, bad, nil, 1, 4096); r.log != msg || r.err != linuxerr.EINVAL {
		t.Errorf("log %q err %v", r.log, r.err)
	}
	// Level 0: no log at all.
	if r := runWith(t, bad, nil, 0, 0); r.log != "" || r.err != linuxerr.EINVAL {
		t.Errorf("level 0: log %q err %v", r.log, r.err)
	}
	// The log needs len+1 bytes (the NUL): exactly enough fits.
	if r := runWith(t, bad, nil, 1, uint32(len(msg)+1)); r.log != msg || r.err != linuxerr.EINVAL {
		t.Errorf("exact fit: log %q err %v", r.log, r.err)
	}
	// One byte short: ENOSPC replaces the verifier's own error; a rotating
	// log keeps the end, a fixed log the beginning.
	r := runWith(t, bad, nil, 1, uint32(len(msg)))
	if r.err != linuxerr.ENOSPC || r.log != msg[1:] {
		t.Errorf("rotating: log %q err %v", r.log, r.err)
	}
	r = runWith(t, bad, nil, 1|logFixed, uint32(len(msg)))
	if r.err != linuxerr.ENOSPC || r.log != msg[:len(msg)-1] {
		t.Errorf("fixed: log %q err %v", r.log, r.err)
	}
	// A program that passes the checks does not escape ENOSPC.
	ok := prog(movImm(0, 0), exit())
	if r := runWith(t, ok, nil, 1, 4096); r.err != nil {
		t.Errorf("ok program: %v", r.err)
	}
}

func TestLogAttributes(t *testing.T) {
	ok := prog(movImm(0, 0), exit())
	for _, c := range []struct {
		level, size uint32
		bad         bool
	}{
		{0, 0, false}, {1, 1 << 20, false}, {1 | 4 | 8, 100, false},
		{0, 100, true},  // a buffer without a level
		{1, 0, true},    // a level without a buffer
		{16, 100, true}, // unknown level bits
		{1, 0xffffffff, true},
	} {
		req := &Request{Insns: ok, LogLevel: c.level, LogSize: c.size}
		_, log, err := Verify(req)
		if c.bad && err != linuxerr.EINVAL {
			t.Errorf("level %d size %d: err %v, want EINVAL", c.level, c.size, err)
		}
		if !c.bad && err != nil {
			t.Errorf("level %d size %d: err %v", c.level, c.size, err)
		}
		if c.bad && len(log) != 0 {
			t.Errorf("level %d size %d: log %q", c.level, c.size, log)
		}
	}
}

func TestCFGMarksAndPostorder(t *testing.T) {
	// 0: r0 = 0; 1: if r0 == 0 goto 4; 2: r0 = 1; 3: ja 0 (to 4); 4: exit
	p := prog(movImm(0, 0), jImm(ebpf.OpJEQ, 0, 0, 2), movImm(0, 1), ja(0), exit())
	r := run(t, p)
	r.wantErr(t, nil, "")
	e := r.env
	for i, want := range []bool{false, false, false, false, true} {
		if e.jmpPoint[i] != want {
			t.Errorf("jmpPoint[%d] = %v, want %v", i, e.jmpPoint[i], want)
		}
	}
	// Postorder: the exit first, the entry last; every instruction once.
	if len(e.postorder) != 5 || e.postorder[0] != 4 || e.postorder[4] != 0 {
		t.Errorf("postorder = %v", e.postorder)
	}
	for pos, i := range e.postorder {
		if e.postorderNum[i] != pos {
			t.Errorf("postorderNum[%d] = %d, want %d", i, e.postorderNum[i], pos)
		}
	}
}

func TestVerifyResultLogIsReturned(t *testing.T) {
	bad := prog(movImm(0, 0), movImm(0, 1))
	_, log, err := Verify(&Request{Insns: bad, LogLevel: 1, LogSize: 4096})
	if err != linuxerr.EINVAL || !bytes.Contains(log, []byte("last insn is not an exit or jmp")) {
		t.Errorf("err %v log %q", err, log)
	}
}
