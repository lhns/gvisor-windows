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

package netfilter

import (
	"bytes"
	"errors"
	"fmt"

	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/sentry/ebpfhooks"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// The "bpf" match, revision 1 (ADR 0079): net/netfilter/xt_bpf.c and
// include/uapi/linux/netfilter/xt_bpf.h at Linux a79543c1. A SOCKET_FILTER
// program, taken from a pinned path or an fd when the rule is installed, runs
// over each packet from its network header on; a non-zero result matches.
//
// Deviations: mode XT_BPF_MODE_BYTECODE and revision 0 (classic BPF) are
// refused with EINVAL.
//
// The matcher holds its program through a ProgList that a packet being matched
// acquires for the run. The reference is dropped by Release (stack.MatcherReleaser)
// when the rule is replaced or the stack closes, as bpf_mt_destroy does when
// the rule is destroyed; a packet racing with that sees no match.

const (
	matcherNameBPF = "bpf"
	bpfRevision    = 1

	xtBPFModeBytecode = 0
	xtBPFModePinned   = 1 // XT_BPF_MODE_FD_PINNED, XT_BPF_MODE_PATH_PINNED
	xtBPFModeFDELF    = 2

	// struct xt_bpf_info_v1: mode, num_elem, fd, then bpf_program[64] or
	// path[XT_BPF_PATH_MAX], then the kernel's pointer.
	xtBPFPathMax     = 512
	xtBPFInfoV1Size  = 8 + xtBPFPathMax + 8
	xtBPFInfoPathOff = 8
)

// BPFProgramResolver is implemented by the IDMapper that SetEntries is given
// when the sandbox runs with --ebpf: it resolves the program of a bpf match in
// the context of the task that installs the rule. Both methods return the
// program with a reference taken for the caller, and errors that carry the
// errno bpf_prog_get_type and bpf_prog_get_type_path give.
type BPFProgramResolver interface {
	SocketFilterFromFD(fd int32) (*ebpf.Program, error)
	SocketFilterFromPath(path string) (*ebpf.Program, error)
}

// errnoError is a matcher failure with an errno of its own; the generic
// "bad matcher" failure is EINVAL.
type errnoError struct{ err *syserr.Error }

func (e errnoError) Error() string { return e.err.String() }

// matcherErrno is the errno SetEntries reports for a failed matcher.
func matcherErrno(err error) *syserr.Error {
	var ee errnoError
	if errors.As(err, &ee) {
		return ee.err
	}
	return syserr.ErrInvalidArgument
}

func init() {
	registerMatchMaker(bpfMarshaler{})
}

// bpfMarshaler implements matchMaker for the bpf match.
type bpfMarshaler struct{}

func (bpfMarshaler) name() string { return matcherNameBPF }

func (bpfMarshaler) revision() uint8 { return bpfRevision }

// marshal implements matchMaker.marshal: the info as it was installed (the
// kernel's pointer reads back as zero).
func (bpfMarshaler) marshal(mr matcher) []byte {
	m := mr.(*bpfMatcher)
	return marshalEntryMatch(matcherNameBPF, m.info[:])
}

// unmarshal implements matchMaker.unmarshal (bpf_mt_check_v1).
func (bpfMarshaler) unmarshal(mapper IDMapper, _ *stack.Stack, buf []byte, _ stack.IPHeaderFilter) (stack.Matcher, error) {
	res, ok := mapper.(BPFProgramResolver)
	if !ok {
		// Without --ebpf there is no bpf match.
		return nil, fmt.Errorf("bpf match needs --ebpf")
	}
	if len(buf) != xtBPFInfoV1Size {
		return nil, fmt.Errorf("bad size for bpf match: %d", len(buf))
	}
	m := &bpfMatcher{}
	copy(m.info[:], buf)
	var prog *ebpf.Program
	var err error
	switch mode := uint16(buf[0]) | uint16(buf[1])<<8; mode {
	case xtBPFModeFDELF:
		fd := int32(uint32(buf[4]) | uint32(buf[5])<<8 | uint32(buf[6])<<16 | uint32(buf[7])<<24)
		prog, err = res.SocketFilterFromFD(fd)
	case xtBPFModePinned:
		path := buf[xtBPFInfoPathOff : xtBPFInfoPathOff+xtBPFPathMax]
		n := bytes.IndexByte(path, 0)
		if n < 0 {
			// strnlen(path, XT_BPF_PATH_MAX) == XT_BPF_PATH_MAX.
			return nil, errnoError{syserr.ErrInvalidArgument}
		}
		prog, err = res.SocketFilterFromPath(string(path[:n]))
	default:
		// XT_BPF_MODE_BYTECODE (classic BPF) is not supported; the rest are
		// invalid.
		return nil, errnoError{syserr.ErrInvalidArgument}
	}
	if err != nil {
		return nil, errnoError{syserr.FromError(err)}
	}
	m.prog.Replace(ebpf.NewProgList([]*ebpf.Program{prog}))
	prog.DecRef() // the list holds its own reference
	return m, nil
}

// bpfMatcher is the bpf match.
type bpfMatcher struct {
	prog ebpf.ProgListRef
	info [xtBPFInfoV1Size]byte
}

var _ stack.MatcherReleaser = (*bpfMatcher)(nil)

// Release implements stack.MatcherReleaser (bpf_mt_destroy: bpf_prog_put).
func (m *bpfMatcher) Release() { m.prog.Replace(nil) }

func (*bpfMatcher) name() string { return matcherNameBPF }

func (*bpfMatcher) revision() uint8 { return bpfRevision }

// Match implements stack.Matcher.Match (bpf_mt_v1): the program runs with the
// packet's skb context, which has the sending socket on egress and none on
// ingress hooks (the packet's socket is orphaned or not yet known there).
func (m *bpfMatcher) Match(hook stack.Hook, pkt *stack.PacketBuffer, _, _ string) (bool, bool) {
	r := ebpfhooks.SandboxRunner()
	if r == nil {
		return false, false
	}
	ingress := hook == stack.Prerouting || hook == stack.Input
	var sock *ebpfhooks.SockState
	if !ingress {
		sock = ebpfhooks.OwnerState(pkt.Owner)
	}
	l := m.prog.Acquire()
	if l == nil {
		return false, false
	}
	cx := ebpfhooks.NewSkbCtx(pkt, sock, ingress, r.Clock())
	ret := r.RunFilter(l.Progs()[0], cx)
	cx.Release()
	l.Release()
	return ret != 0, false
}
