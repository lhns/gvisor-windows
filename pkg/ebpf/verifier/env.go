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
	"errors"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// ErrNotImplemented is what Verify returns for a program that passes every
// check done so far: the main pass (ADR 0080 stages 2 to 4) does not exist
// yet. It is not a Linux errno.
var ErrNotImplemented = errors.New("verifier: the main pass is not implemented yet")

// ErrLoopsNotImplemented is what Verify returns for a program with a live
// back-edge: loops are ADR 0080 stage 3. It is not a Linux errno.
var ErrLoopsNotImplemented = errors.New("verifier: loops are not implemented yet (stage 3)")

// ErrPointersNotImplemented is what Verify returns for an instruction that
// needs register typing (memory access, pointer arithmetic, calls, map
// loads): ADR 0080 stage 2, chunk 2. It is not a Linux errno.
var ErrPointersNotImplemented = errors.New("verifier: pointer typing is not implemented yet (stage 2, chunk 2)")

// env is struct bpf_verifier_env, for a program of one function.
type env struct {
	req *Request
	log *vlog
	raw []linux.EBPFInstruction

	// maps are the used maps, deduplicated, in order of first use
	// (used_maps); mapIdx maps an LD_IMM64's index to 1 + its map.
	maps   []maps.Map
	mapIdx map[int]uint16

	cfg      cfg
	jmpPoint []bool // mark_jump_target

	// postorder is the instruction order of bpf_compute_postorder.
	postorder    []int
	postorderNum []int
}

// Verify checks a program as bpf_check() does for a privileged load. On
// failure it returns Linux's errno and the log so far; a log that did not
// fit LogSize gives ENOSPC, also for a program that verified.
func Verify(req *Request) (*Result, []byte, error) {
	l, err := newLog(req.LogLevel, req.LogSize)
	if err != nil {
		return nil, nil, err
	}
	e := &env{req: req, log: l, raw: req.Insns}
	ret := e.check()
	buf, lerr := l.finalize()
	if lerr != nil {
		ret = lerr
	}
	if ret != nil {
		return nil, buf, ret
	}
	return &Result{Log: buf}, buf, nil
}

// check is bpf_check up to the main pass.
func (e *env) check() error {
	if len(e.raw) == 0 {
		return linuxerr.EINVAL
	}
	if isLdimm64(&e.raw[len(e.raw)-1]) {
		e.log.printf("invalid bpf_ld_imm64 insn\n")
		return linuxerr.EINVAL
	}
	if err := e.addSubprogs(); err != nil {
		return err
	}
	if err := e.checkSubprogs(); err != nil {
		return err
	}
	if err := e.checkAndResolveInsns(); err != nil {
		return err
	}
	if err := e.addKfuncs(); err != nil {
		return err
	}
	if err := e.checkCFG(); err != nil {
		return err
	}
	e.computePostorder()
	return ErrNotImplemented
}

// addKfuncs is add_kfuncs: a kfunc call needs the kernel's BTF, which the
// Sentry has not.
func (e *env) addKfuncs() error {
	for i := range e.raw {
		in := &e.raw[i]
		if in.Code == ebpf.ClassJMP|ebpf.OpCALL && in.Registers>>4 == ebpf.PseudoKfuncCall {
			e.log.printf("kfunc calls are not supported\n")
			return linuxerr.EINVAL
		}
		if isLdimm64(in) {
			i++
		}
	}
	return nil
}
