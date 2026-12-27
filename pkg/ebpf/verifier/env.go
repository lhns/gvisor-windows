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
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// The prog_flags that decide env->strict_alignment (the host is x86 with
// efficient unaligned access).
const (
	progFlagStrictAlignment = 1 << 0 // BPF_F_STRICT_ALIGNMENT
	progFlagAnyAlignment    = 1 << 1 // BPF_F_ANY_ALIGNMENT
)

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

	// The loops (insn_aux_data[].loop and .loop_header, env->idoms): loops[h]
	// is the loop that has insn h as its header, loopHeader[i] the header of
	// the innermost loop that insn i is in other than its own (-1: none),
	// idoms[i] the immediate dominator of insn i (-1: the entry).
	loops      []*loop
	loopHeader []int
	idoms      []int

	// postorder is the instruction order of bpf_compute_postorder.
	postorder    []int
	postorderNum []int

	// constRegMask and constRegVals are insn_aux_data's const_reg_mask and
	// const_reg_vals (bpf_compute_const_regs).
	constRegMask []uint16
	constRegVals [][10]uint32

	// liveRegsBefore is insn_aux_data[].live_regs_before.
	liveRegsBefore []uint16

	// The main pass.
	flow        *flow
	curState    *verifierState // env->cur_state, nil while the flow has the state
	curFlow     *flowState     // the flow state of curState in flowAdd (container_of)
	head        []*stackElem   // env->head: states pushed by the insn
	insnIdx     int
	prevInsnIdx int
	seen        []bool // insn_aux_data[].seen

	insnProcessed    uint32
	maxStatesPerInsn uint32
	totalStates      uint32
	peakStates       uint32

	// The limits of the load: cost is env->cost, mem env->mem (the bytes of
	// the states of the flow and of the tables), see checkLimits.
	cost        uint64
	mem         uint64
	maxCost     uint64
	passMaxCost uint64
	maxMem      uint64
	overLimit   bool

	// thresholdsEpoch and ivOperand are insn_aux_data's (collectIvThresholds).
	thresholdsEpoch []uint32
	ivOperand       []uint8

	// The path-sensitive run (failing_path.c, passes.go): pathSensitive is
	// env->path_sensitive, runHasGuess, tooDeep and runOverBudget the fields of
	// the same names. tooDeep and runOverBudget are written by a pass (see
	// resetPass). logPos is where the log of the current path ends.
	pathSensitive, runHasGuess, tooDeep, runOverBudget bool
	logPos                                             int
	fp                                                 failingPath

	// extraValues is env->extra_values: a guess gave values that the code does not.
	extraValues bool

	// newLinearXreg is env->new_linear_xreg.
	newLinearXreg bool

	// eq is env->eq_env.
	eq *eqEnv

	// loopEntryCnt is env->loop_entry_cnt.
	loopEntryCnt uint32

	// What a privileged load has (bpf_allow_ptr_leaks, bpf_bypass_spec_v1,
	// bpf_allow_uninit_stack); callers reject unprivileged loads before
	// Verify. The checks of the next chunks read them.
	allowPtrLeaks    bool
	bypassSpecV1     bool
	allowUninitStack bool

	// strictAlignment is env->strict_alignment.
	strictAlignment bool

	// idGen is env->id_gen (bpf_new_id).
	idGen uint32

	// pktPairs are env->pkt_pairs (check_pkt_ids, join_pkt_id).
	pktPairs []pktPair

	// exitIdx is the last exit insn (subprog_info->exit_idx), or -1.
	exitIdx int

	// ptrType is insn_aux_data[].ptr_type (save_aux_ptr_type).
	ptrType []regType

	// helperAux is Insn.Aux.Helper of each CALL.
	helperAux []*helpers.Proto

	// ctxAux is what the interpreter needs for an insn that accesses the
	// context or a socket.
	ctxAux []ctxAux

	// testPeel is testOpts.peel.
	testPeel uint32

	// The passes (do_check_all): prec is struct bpf_precision, err the first
	// error of the pass (env->err) at insn errInsn, imprecise: a state before
	// the first error is imprecise, forLog: the pass that writes the log,
	// memBase: env->mem without the states of a pass.
	prec        *precision
	err         error
	errInsn     int
	pass        int
	forLog      bool
	imprecise   bool
	callsJoined bool
	joinedMem   bool // see join_plain_mem()
	memBase     uint64

	// insn_aux_data of precision.c: use_regs and def_regs, the stack slots
	// that an insn may read and write and that are live before it (liveness.c,
	// see stackmasks.go), the registers that are stack pointers, and
	// suspect_loops (of the states that got to the insn, a fixup of the pass).
	useRegs, defRegs             []uint16
	mayRead, mayWrite, liveStack []uint64
	// stackMasks has the masks of half-slots (frame_masks), curInsn the insn
	// that helperStackAccess looks at.
	stackMasks *frameMasks
	curInsn    int
	stackPtrs  []uint16
	suspectAux []uint64

	// stackDepth is the deepest stack byte used (grow_stack_state).
	stackDepth int

	// code collects what the verified program tells the hook.
	code struct {
		packetWrite, directPacketAccess, usesOptval bool
	}
}

// ctxAux is Insn.Aux's CtxField, CtxShift and CtxKind of one insn.
type ctxAux struct {
	field uint16
	shift uint8
	kind  ctx.Kind
}

// testOpts are what the tests change: the limits of the load, and the number
// of trips that every loop peels (pass 0 peels none; the passes after the
// first error will, stage 4).
type testOpts struct {
	maxCost, maxMem uint64
	peel            uint32
}

// Verify checks a program as bpf_check() does for a privileged load. On
// failure it returns Linux's errno and the log so far; a log that did not
// fit LogSize gives ENOSPC, also for a program that verified.
func Verify(req *Request) (*Result, []byte, error) { return verifyWith(req, testOpts{}) }

func verifyWith(req *Request, o testOpts) (*Result, []byte, error) {
	l, err := newLog(req.LogLevel, req.LogSize)
	if err != nil {
		return nil, nil, err
	}
	e := newEnv(req, l, o)
	ret := e.check()
	e.printVerificationStats()
	buf, lerr := l.finalize()
	if lerr != nil {
		ret = lerr
	}
	if ret != nil {
		return nil, buf, ret
	}
	code, err := e.buildCode()
	if err != nil {
		return nil, buf, err
	}
	return &Result{Code: code, Log: buf, Processed: e.insnProcessed, Guarded: e.guardedLoops(), RunBound: e.runBound()}, buf, nil
}

// newEnv is the state of bpf_check for a request.
func newEnv(req *Request, l *vlog, o testOpts) *env {
	// The pass rewrites instructions (bpf_prune_dead_branches): work on a copy.
	e := &env{
		eq:               &eqEnv{},
		req:              req,
		log:              l,
		raw:              append([]linux.EBPFInstruction(nil), req.Insns...),
		allowPtrLeaks:    true,
		bypassSpecV1:     true,
		allowUninitStack: true,
		strictAlignment:  req.ProgFlags&progFlagStrictAlignment != 0 && req.ProgFlags&progFlagAnyAlignment == 0,
		exitIdx:          -1,
		maxCost:          maxCost,
		passMaxCost:      ^uint64(0),
		maxMem:           maxMem,
		mem:              uint64(len(req.Insns)) * sizeofAux,
		testPeel:         o.peel,
	}
	if o.maxCost != 0 {
		e.maxCost = o.maxCost
	}
	if o.maxMem != 0 {
		e.maxMem = o.maxMem
	}
	return e
}

// printVerificationStats is print_verification_stats, without the
// BPF_LOG_STATS lines (timing and per-subprogram counters). User space
// parses the last line.
func (e *env) printVerificationStats() {
	e.log.printf("processed %d insns (limit 0) max_states_per_insn %d total_states %d peak_states %d mark_read 0\n",
		e.insnProcessed, e.maxStatesPerInsn, e.totalStates, e.peakStates)
}

// buildCode is the decoded program of a successful check: the instructions
// as the pass left them (a branch with a constant outcome is the jump it
// takes), what the verifier saw, and the maps.
func (e *env) buildCode() (*ebpf.Code, error) {
	insns, err := ebpf.Decode(e.raw)
	if err != nil {
		return nil, err
	}
	for i := range insns {
		insns[i].Aux.Seen = e.seen[i]
		insns[i].Aux.MapIdx = e.mapIdx[i]
		insns[i].Aux.Helper = e.helperAux[i]
		a := &e.ctxAux[i]
		insns[i].Aux.CtxField, insns[i].Aux.CtxShift, insns[i].Aux.CtxKind = a.field, a.shift, a.kind
	}
	return &ebpf.Code{
		Type:           e.req.Type,
		ExpectedAttach: e.req.ExpectedAttach,
		Insns:          insns,
		Maps:           e.maps,

		StackDepth:         uint32(e.stackDepth),
		DirectPacketAccess: e.code.directPacketAccess,
		PacketWrite:        e.code.packetWrite,
		UsesOptval:         e.code.usesOptval,
	}, nil
}

// check is bpf_check up to the main pass.
// check is the part of bpf_check from the instruction checks to the end of
// the main pass.
func (e *env) check() error {
	if err := e.checkStructure(); err != nil {
		return err
	}
	return e.mainPass()
}

// mainPass is bpf_check from bpf_compute_const_regs on.
func (e *env) mainPass() error {
	if err := e.prepare(); err != nil {
		return err
	}
	return e.doCheckAll()
}

// prepare is the part of mainPass before do_check_all.
func (e *env) prepare() error {
	e.seen = make([]bool, len(e.raw))
	e.ptrType = make([]regType, len(e.raw))
	e.ctxAux = make([]ctxAux, len(e.raw))
	e.helperAux = make([]*helpers.Proto, len(e.raw))
	if err := e.computeConstRegs(); err != nil {
		return err
	}
	if err := e.pruneDeadBranches(); err != nil {
		return err
	}
	e.computeIdoms()
	if err := e.computeLoops(); err != nil {
		return err
	}
	for _, l := range e.loops {
		if l != nil {
			l.peelCnt = e.testPeel
		}
	}
	return e.computeLiveRegs()
}

// checkStructure is bpf_check up to bpf_compute_postorder: the checks that
// need no state.
func (e *env) checkStructure() error {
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
	return nil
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
