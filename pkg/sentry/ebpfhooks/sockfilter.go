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

package ebpfhooks

import (
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/ebpffd"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Socket filters (SO_ATTACH_BPF): net/core/filter.c sk_attach_bpf,
// sk_detach_filter, sk_get_filter and sk_filter_trim_cap at Linux a79543c1.

// SocketFilter is a socket's sk_filter for an eBPF program. The zero value has
// none. It publishes a ProgList of the one program, which holds a reference on
// it; a run holds the list, so detaching or closing the socket while a packet
// is being filtered does not free the program.
type SocketFilter struct {
	mu   sync.Mutex
	reg  *ebpf.Registry
	prog ebpf.ProgListRef

	// Classic is set while a classic filter (SO_ATTACH_FILTER) is attached.
	// Netstack accepts those without running them; the flag lets detach tell
	// "nothing attached" (ENOENT) from that.
	Classic atomic.Bool
}

// Attached reports whether a program is attached: the one atomic load a
// delivery site pays.
func (f *SocketFilter) Attached() bool { return !f.prog.Empty() }

// Attach is SO_ATTACH_BPF (sk_attach_bpf, bpf_prog_get_type): the program of
// fd, which must be a SOCKET_FILTER program (EBADF for no such fd, EINVAL for
// anything else), replaces any filter.
func (f *SocketFilter) Attach(t *kernel.Task, fd int32) error {
	reg := t.Kernel().EBPF()
	file := t.GetFile(fd)
	if file == nil {
		return linuxerr.EBADF
	}
	defer file.DecRef(t)
	pfd, ok := file.Impl().(*ebpffd.ProgramFD)
	if !ok || pfd.Program().ProgType() != linux.BPF_PROG_TYPE_SOCKET_FILTER {
		return linuxerr.EINVAL
	}
	list := ebpf.NewProgList([]*ebpf.Program{pfd.Program()})

	f.mu.Lock()
	defer f.mu.Unlock()
	f.setLocked(reg, list)
	return nil
}

// setLocked publishes list (taking over the caller's reference) and counts the
// filter in reg if the socket had none.
func (f *SocketFilter) setLocked(reg *ebpf.Registry, list *ebpf.ProgList) {
	counted := f.Attached()
	f.prog.Replace(list)
	if !counted {
		f.reg = reg
		reg.SocketFilterChange(1)
	}
}

// inheritFrom gives f the filter of src, with a reference of its own (a cloned
// socket's sk_filter, sk_clone_lock). f must be fresh.
func (f *SocketFilter) inheritFrom(src *SocketFilter) {
	if src.prog.Empty() {
		return
	}
	src.mu.Lock()
	list, reg := src.prog.Acquire(), src.reg
	src.mu.Unlock()
	if list == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// Acquire's reference becomes f's.
	f.setLocked(reg, list)
}

// Detach is SO_DETACH_FILTER/SO_DETACH_BPF (sk_detach_filter): ENOENT if
// nothing is attached.
func (f *SocketFilter) Detach() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.prog.Empty() {
		return linuxerr.ENOENT
	}
	f.prog.Replace(nil)
	f.reg.SocketFilterChange(-1)
	return nil
}

// Release drops the filter when the socket goes away.
func (f *SocketFilter) Release() {
	if f.Attached() {
		f.Detach()
	}
}

// Run is sk_filter_trim_cap's filter step over a packet of length pktLen as
// the program sees it (skb->len): it returns the length to keep, which is pktLen
// when nothing is attached or the program returned more, and 0 to drop. The
// caller trims. minLen is the least the packet may be trimmed to.
func (f *SocketFilter) Run(r *Runner, cx ctx.Context, pktLen, minLen int) int {
	l := f.prog.Acquire()
	if l == nil {
		return pktLen
	}
	n := r.RunFilter(l.Progs()[0], cx)
	l.Release()
	if n == 0 {
		return 0
	}
	if uint64(n) >= uint64(pktLen) {
		return pktLen
	}
	return max(minLen, int(n))
}

// runIngress runs the socket's filter over a received packet at delivery to
// its owner, with the packet seen from the transport header on, and trims the
// packet to the result. It returns false if the packet is dropped.
func (f *SocketFilter) runIngress(r *Runner, st *SockState, pkt *stack.PacketBuffer) bool {
	if !f.Attached() {
		return true
	}
	hdr := len(pkt.TransportHeader().Slice())
	cx := NewSkbCtx(pkt, st, true, r.clock)
	cx.SetBase(len(pkt.NetworkHeader().Slice()))
	total := hdr + pkt.Data().Size()
	keep := f.Run(r, cx, total, hdr)
	cx.Release()
	if keep == 0 {
		return false
	}
	if keep < total {
		pkt.Data().CapLength(keep - hdr)
	}
	return true
}
