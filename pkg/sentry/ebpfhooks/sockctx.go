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
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
)

// SockCtx is struct bpf_sock: the context of CGROUP_SOCK programs and the
// target of loads through a socket pointer. The fields hold what a program's
// load returns, i.e. Linux's raw memory values read as the field's integer:
// addresses are the network-order bytes read as a little-endian word, DstPort
// the network-order halfword, SrcPort the host-order port
// (bpf_sock_convert_ctx_access, net/core/filter.c).
//
// The caller (the socket layer, H3) fills it from the socket. Writable fields
// (bound_dev_if, mark, priority, for socket create/release) are read back
// from here after the run.
type SockCtx struct {
	BoundDevIf, Family, Type, Protocol, Mark, Priority uint32
	SrcIP4                                             uint32
	SrcIP6                                             [4]uint32
	SrcPort                                            uint32
	DstPort                                            uint32
	DstIP4                                             uint32
	DstIP6                                             [4]uint32
	State, RxQueueMapping                              uint32

	// Sock is the socket's BPF state (cookie and uid), or nil.
	Sock *SockState

	clock ctx.Clock
	task  taskIDs
}

// taskIDs is the current task of a hook that runs in a syscall.
type taskIDs struct {
	set                 bool
	tgid, pid, uid, gid uint32
}

// SetTask gives the context its current task.
func (c *taskIDs) SetTask(tgid, pid, uid, gid uint32) {
	c.set, c.tgid, c.pid, c.uid, c.gid = true, tgid, pid, uid, gid
}

// CurrentTask implements ctx.TaskInfo.
func (c *taskIDs) CurrentTask() (tgid, pid, uid, gid uint32, ok bool) {
	return c.tgid, c.pid, c.uid, c.gid, c.set
}

// SetClock sets the clock behind bpf_ktime_get_ns.
func (c *SockCtx) SetClock(cl ctx.Clock) { c.clock = cl }

// SetTask gives the context its current task.
func (c *SockCtx) SetTask(tgid, pid, uid, gid uint32) { c.task.SetTask(tgid, pid, uid, gid) }

// CurrentTask implements ctx.TaskInfo.
func (c *SockCtx) CurrentTask() (tgid, pid, uid, gid uint32, ok bool) { return c.task.CurrentTask() }

// MonotonicNS implements ctx.Clock.
func (c *SockCtx) MonotonicNS() uint64 { return c.clock.MonotonicNS() }

// BootNS implements ctx.Clock.
func (c *SockCtx) BootNS() uint64 { return c.clock.BootNS() }

// SocketCookie implements ctx.SocketInfo.
func (c *SockCtx) SocketCookie() uint64 {
	if c.Sock == nil {
		return 0
	}
	return c.Sock.Cookie()
}

// SocketUID implements ctx.SocketInfo.
func (c *SockCtx) SocketUID() (uint32, bool) {
	if c.Sock == nil {
		return 0, false
	}
	return c.Sock.UID(), true
}

// Packet implements ctx.Context: no packet.
func (*SockCtx) Packet() []byte { return nil }

// Load implements ctx.Context (the Sock* ids).
func (c *SockCtx) Load(f ctx.FieldID) uint64 {
	switch f {
	case ctx.SockBoundDevIf:
		return uint64(c.BoundDevIf)
	case ctx.SockFamily:
		return uint64(c.Family)
	case ctx.SockType:
		return uint64(c.Type)
	case ctx.SockProtocol:
		return uint64(c.Protocol)
	case ctx.SockMark:
		return uint64(c.Mark)
	case ctx.SockPriority:
		return uint64(c.Priority)
	case ctx.SockSrcIP4:
		return uint64(c.SrcIP4)
	case ctx.SockSrcIP6_0, ctx.SockSrcIP6_1, ctx.SockSrcIP6_2, ctx.SockSrcIP6_3:
		return uint64(c.SrcIP6[f-ctx.SockSrcIP6_0])
	case ctx.SockSrcPort:
		return uint64(c.SrcPort)
	case ctx.SockDstPort:
		return uint64(c.DstPort)
	case ctx.SockDstIP4:
		return uint64(c.DstIP4)
	case ctx.SockDstIP6_0, ctx.SockDstIP6_1, ctx.SockDstIP6_2, ctx.SockDstIP6_3:
		return uint64(c.DstIP6[f-ctx.SockDstIP6_0])
	case ctx.SockState:
		return uint64(c.State)
	case ctx.SockRxQueueMapping:
		return uint64(c.RxQueueMapping)
	}
	return 0
}

// LoadSock implements ctx.SockContext.
func (c *SockCtx) LoadSock(f ctx.FieldID) uint64 { return c.Load(f) }

// Store implements ctx.Context: bound_dev_if, mark and priority.
func (c *SockCtx) Store(f ctx.FieldID, v uint64) bool {
	switch f {
	case ctx.SockBoundDevIf:
		c.BoundDevIf = uint32(v)
	case ctx.SockMark:
		c.Mark = uint32(v)
	case ctx.SockPriority:
		c.Priority = uint32(v)
	default:
		return false
	}
	return true
}

// SockAddrCtx is struct bpf_sock_addr, the context of CGROUP_SOCK_ADDR
// programs (sock_addr_convert_ctx_access, net/core/filter.c). The user_*
// fields are the address the program may rewrite, in the representation a
// load returns: IPs as little-endian words of the network-order bytes, ports
// as the network-order halfword (a store writes the low 16 bits). The caller
// converts to and from the syscall's sockaddr.
type SockAddrCtx struct {
	UserFamily uint32
	UserIP4    uint32
	UserIP6    [4]uint32
	UserPort   uint32

	Family, Type, Protocol uint32

	// MsgSrcIP4 and MsgSrcIP6 are the UDP sendmsg source address (the
	// t_ctx of __cgroup_bpf_run_filter_sock_addr).
	MsgSrcIP4 uint32
	MsgSrcIP6 [4]uint32

	// Sk is the socket behind bpf_sock_addr.sk; its Sock may be nil.
	Sk SockCtx

	clock ctx.Clock
	task  taskIDs
}

// SetClock sets the clock behind bpf_ktime_get_ns.
func (c *SockAddrCtx) SetClock(cl ctx.Clock) { c.clock, c.Sk.clock = cl, cl }

// SetTask gives the context its current task.
func (c *SockAddrCtx) SetTask(tgid, pid, uid, gid uint32) { c.task.SetTask(tgid, pid, uid, gid) }

// CurrentTask implements ctx.TaskInfo.
func (c *SockAddrCtx) CurrentTask() (tgid, pid, uid, gid uint32, ok bool) {
	return c.task.CurrentTask()
}

// MonotonicNS implements ctx.Clock.
func (c *SockAddrCtx) MonotonicNS() uint64 { return c.clock.MonotonicNS() }

// BootNS implements ctx.Clock.
func (c *SockAddrCtx) BootNS() uint64 { return c.clock.BootNS() }

// SocketCookie implements ctx.SocketInfo.
func (c *SockAddrCtx) SocketCookie() uint64 { return c.Sk.SocketCookie() }

// SocketUID implements ctx.SocketInfo.
func (c *SockAddrCtx) SocketUID() (uint32, bool) { return c.Sk.SocketUID() }

// Packet implements ctx.Context: no packet.
func (*SockAddrCtx) Packet() []byte { return nil }

// LoadSock implements ctx.SockContext (bpf_sock_addr.sk).
func (c *SockAddrCtx) LoadSock(f ctx.FieldID) uint64 { return c.Sk.Load(f) }

// Load implements ctx.Context.
func (c *SockAddrCtx) Load(f ctx.FieldID) uint64 {
	switch f {
	case ctx.SockAddrUserFamily:
		return uint64(c.UserFamily)
	case ctx.SockAddrUserIP4:
		return uint64(c.UserIP4)
	case ctx.SockAddrUserIP6_0, ctx.SockAddrUserIP6_1, ctx.SockAddrUserIP6_2, ctx.SockAddrUserIP6_3:
		return uint64(c.UserIP6[f-ctx.SockAddrUserIP6_0])
	case ctx.SockAddrUserIP6_01:
		return uint64(c.UserIP6[0]) | uint64(c.UserIP6[1])<<32
	case ctx.SockAddrUserIP6_23:
		return uint64(c.UserIP6[2]) | uint64(c.UserIP6[3])<<32
	case ctx.SockAddrUserPort:
		return uint64(c.UserPort)
	case ctx.SockAddrFamily:
		return uint64(c.Family)
	case ctx.SockAddrType:
		return uint64(c.Type)
	case ctx.SockAddrProtocol:
		return uint64(c.Protocol)
	case ctx.SockAddrMsgSrcIP4:
		return uint64(c.MsgSrcIP4)
	case ctx.SockAddrMsgSrcIP6_0, ctx.SockAddrMsgSrcIP6_1, ctx.SockAddrMsgSrcIP6_2, ctx.SockAddrMsgSrcIP6_3:
		return uint64(c.MsgSrcIP6[f-ctx.SockAddrMsgSrcIP6_0])
	case ctx.SockAddrMsgSrcIP6_12:
		return uint64(c.MsgSrcIP6[1]) | uint64(c.MsgSrcIP6[2])<<32
	case ctx.SockAddrSk:
		return 1
	}
	return 0
}

// Store implements ctx.Context for the writable fields (user_ip4, user_ip6,
// user_port, msg_src_ip4, msg_src_ip6). The port keeps its low 16 bits.
func (c *SockAddrCtx) Store(f ctx.FieldID, v uint64) bool {
	switch f {
	case ctx.SockAddrUserIP4:
		c.UserIP4 = uint32(v)
	case ctx.SockAddrUserIP6_0, ctx.SockAddrUserIP6_1, ctx.SockAddrUserIP6_2, ctx.SockAddrUserIP6_3:
		c.UserIP6[f-ctx.SockAddrUserIP6_0] = uint32(v)
	case ctx.SockAddrUserIP6_01:
		c.UserIP6[0], c.UserIP6[1] = uint32(v), uint32(v>>32)
	case ctx.SockAddrUserIP6_23:
		c.UserIP6[2], c.UserIP6[3] = uint32(v), uint32(v>>32)
	case ctx.SockAddrUserPort:
		c.UserPort = uint32(uint16(v))
	case ctx.SockAddrMsgSrcIP4:
		c.MsgSrcIP4 = uint32(v)
	case ctx.SockAddrMsgSrcIP6_0, ctx.SockAddrMsgSrcIP6_1, ctx.SockAddrMsgSrcIP6_2, ctx.SockAddrMsgSrcIP6_3:
		c.MsgSrcIP6[f-ctx.SockAddrMsgSrcIP6_0] = uint32(v)
	case ctx.SockAddrMsgSrcIP6_12:
		c.MsgSrcIP6[1], c.MsgSrcIP6[2] = uint32(v), uint32(v>>32)
	default:
		return false
	}
	return true
}

// SockoptCtx is struct bpf_sockopt, the context of CGROUP_SOCKOPT programs
// (cg_sockopt_convert_ctx_access, kernel/bpf/cgroup.c). Optval is the option
// buffer a program reaches through optval/optval_end; the caller fills it
// only when a program of the array has Code.UsesOptval (NeedsOptval) and
// copies it back after the run (optlen 0 means "use the original",
// __cgroup_bpf_run_filter_setsockopt).
type SockoptCtx struct {
	Level, Optname int32
	Optlen         int32
	Optval         []byte

	// Sk is the socket behind bpf_sockopt.sk.
	Sk SockCtx

	retval    int32
	useOptval bool
	clock     ctx.Clock
	task      taskIDs
}

// SetClock sets the clock behind bpf_ktime_get_ns.
func (c *SockoptCtx) SetClock(cl ctx.Clock) { c.clock, c.Sk.clock = cl, cl }

// SetTask gives the context its current task.
func (c *SockoptCtx) SetTask(tgid, pid, uid, gid uint32) { c.task.SetTask(tgid, pid, uid, gid) }

// CurrentTask implements ctx.TaskInfo.
func (c *SockoptCtx) CurrentTask() (tgid, pid, uid, gid uint32, ok bool) {
	return c.task.CurrentTask()
}

// MonotonicNS implements ctx.Clock.
func (c *SockoptCtx) MonotonicNS() uint64 { return c.clock.MonotonicNS() }

// BootNS implements ctx.Clock.
func (c *SockoptCtx) BootNS() uint64 { return c.clock.BootNS() }

// SocketCookie implements ctx.SocketInfo.
func (c *SockoptCtx) SocketCookie() uint64 { return c.Sk.SocketCookie() }

// SocketUID implements ctx.SocketInfo.
func (c *SockoptCtx) SocketUID() (uint32, bool) { return c.Sk.SocketUID() }

// LoadSock implements ctx.SockContext (bpf_sockopt.sk).
func (c *SockoptCtx) LoadSock(f ctx.FieldID) uint64 { return c.Sk.Load(f) }

// BeforeProgram implements programCtx: the option buffer is exposed only to
// programs that use it.
func (c *SockoptCtx) BeforeProgram(code *ebpf.Code) { c.useOptval = code.UsesOptval }

// Retval implements runCtx (bpf_sockopt.retval is the run's retval).
func (c *SockoptCtx) Retval() int32 { return c.retval }

// SetRetval implements runCtx.
func (c *SockoptCtx) SetRetval(v int32) { c.retval = v }

// Packet implements ctx.Context: the option buffer, for programs that use it.
func (c *SockoptCtx) Packet() []byte {
	if !c.useOptval {
		return nil
	}
	return c.Optval
}

// Load implements ctx.Context. optval is the start of the buffer (offset 0)
// and optval_end its end.
func (c *SockoptCtx) Load(f ctx.FieldID) uint64 {
	switch f {
	case ctx.SockoptSk:
		return 1
	case ctx.SockoptOptvalEnd:
		return uint64(len(c.Optval))
	case ctx.SockoptLevel:
		return uint64(uint32(c.Level))
	case ctx.SockoptOptname:
		return uint64(uint32(c.Optname))
	case ctx.SockoptOptlen:
		return uint64(uint32(c.Optlen))
	case ctx.SockoptRetval:
		return uint64(uint32(c.retval))
	}
	return 0
}

// Store implements ctx.Context for level, optname, optlen and retval. Linux
// accepts any value here and checks optlen after the run, which the caller
// does (optlen > the buffer or < -1 is -EFAULT).
func (c *SockoptCtx) Store(f ctx.FieldID, v uint64) bool {
	switch f {
	case ctx.SockoptLevel:
		c.Level = int32(v)
	case ctx.SockoptOptname:
		c.Optname = int32(v)
	case ctx.SockoptOptlen:
		c.Optlen = int32(v)
	case ctx.SockoptRetval:
		c.retval = int32(v)
	default:
		return false
	}
	return true
}

// NeedsOptval reports whether any program in cg's array for at uses the
// option buffer, so that the caller copies it in (and back) only then.
func NeedsOptval(cg Cgroup, at ebpf.CgroupAttachType) bool {
	if cg == nil {
		return false
	}
	l := cg.AcquireEffectiveBPF(at)
	if l == nil {
		return false
	}
	defer l.Release()
	for _, p := range l.Progs() {
		if c := p.Code(); c != nil && c.UsesOptval {
			return true
		}
	}
	return false
}

var (
	_ ctx.Context     = (*SockCtx)(nil)
	_ ctx.SockContext = (*SockCtx)(nil)
	_ ctx.Context     = (*SockAddrCtx)(nil)
	_ ctx.SockContext = (*SockAddrCtx)(nil)
	_ ctx.Context     = (*SockoptCtx)(nil)
	_ ctx.SockContext = (*SockoptCtx)(nil)
	_ runCtx          = (*SockoptCtx)(nil)
)
