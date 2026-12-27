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

package netstack

// The socket-layer eBPF hooks (ADR 0079 M3 H3): CGROUP_SOCK (inet socket
// create and release), CGROUP_SOCK_ADDR (bind, connect, UDP sendmsg and
// recvmsg, getsockname, getpeername) and CGROUP_SOCKOPT (setsockopt,
// getsockopt). They follow kernel/bpf/cgroup.c (__cgroup_bpf_run_filter_sk,
// _sock_addr, _setsockopt, _getsockopt) and the call sites in
// net/ipv4/af_inet.c, net/ipv4/udp.c, net/ipv6/udp.c and net/core/sock.c at
// Linux a79543c1.
//
// Every site is guarded by the socket's BPF state (nil without --ebpf and for
// raw sockets) and one atomic load of the attach count of its attach type, so
// a container without programs pays nothing else.
//
// Deviations: POST_BIND programs do not run (a deny would need an unbind the
// endpoints cannot do); BPF_RET_BIND_NO_CAP_NET_BIND_SERVICE and
// BIND_FORCE_ADDRESS_NO_PORT have no effect (netstack has no privileged-port
// check, and a bind to port 0 is always an ephemeral bind); writes to
// msg_src_ip4/6 and bpf_sock.priority are not applied (netstack cannot select
// the source address of an IPv4 datagram per message and has no SO_PRIORITY);
// the sockopt hook does not see SO_TYPE, SO_DOMAIN and SO_PROTOCOL, which the
// syscall layer answers; a v4-mapped destination rewritten by UDP6_SENDMSG
// gives EOPNOTSUPP, not ENOTSUPP (errno 524 has no syserr value).

import (
	"bytes"
	"encoding/binary"
	"sync/atomic"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/marshal"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/ebpfhooks"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// bpfRuntime is what the socket hooks need of the sandbox: the runner and the
// registry whose attach counts gate every site. Set by EnableBPFHooks.
type bpfRuntime struct {
	runner *ebpfhooks.Runner
	reg    *ebpf.Registry
}

var bpfRT atomic.Pointer[bpfRuntime]

// tcpClose is TCP_CLOSE, the state of a new socket in bpf_sock.state.
const tcpClose = 7

// sockAddrBufLen is sizeof(struct sockaddr_in6): the part of a sockaddr a
// sock_addr program can reach.
const sockAddrBufLen = 28

// runtimeFor returns the runtime if programs of the attach type are attached
// anywhere in the sandbox: one atomic load per site.
func runtimeFor(at ebpf.CgroupAttachType) *bpfRuntime {
	rt := bpfRT.Load()
	if rt == nil || !rt.reg.Attached(at) {
		return nil
	}
	return rt
}

// hookRT is runtimeFor for a socket: nil if the socket has no BPF state or
// cgroup.
func (s *sock) hookRT(at ebpf.CgroupAttachType) *bpfRuntime {
	if s.bpf == nil || s.bpf.Cgroup() == nil {
		return nil
	}
	return runtimeFor(at)
}

// bpfError is the errno a program run gives: ret is the (negative) retval.
func bpfError(ret int32) *syserr.Error {
	e := unix.Errno(-ret)
	if ret >= 0 || !syserr.IsValid(e) {
		return syserr.ErrNotPermitted
	}
	return syserr.FromHost(e)
}

type taskSetter interface {
	SetTask(tgid, pid, uid, gid uint32)
}

// setBPFTask gives a context its current task, as helpers like
// bpf_get_current_pid_tgid see it (ids in the root namespace).
func setBPFTask(t *kernel.Task, c taskSetter) {
	if t == nil {
		return
	}
	cr := t.Credentials()
	c.SetTask(uint32(t.TGIDInRoot()), uint32(t.Kernel().RootPIDNamespace().IDOfTask(t)), uint32(cr.RealKUID), uint32(cr.RealKGID))
}

func bswap16(v uint16) uint32 { return uint32(v>>8 | v<<8) }

// ipWords returns the address as bpf_sock/bpf_sock_addr hold it: little-endian
// words of the network-order bytes, in the field of its family.
func ipWords(a tcpip.Address, family int, v4 *uint32, v6 *[4]uint32) {
	b := a.AsSlice()
	switch {
	case family == linux.AF_INET && len(b) == 4:
		*v4 = binary.LittleEndian.Uint32(b)
	case family == linux.AF_INET6 && len(b) == 16:
		for i := range v6 {
			v6[i] = binary.LittleEndian.Uint32(b[4*i:])
		}
	}
}

// fillBPFSock fills the bpf_sock view of the socket.
func (s *sock) fillBPFSock(c *ebpfhooks.SockCtx) {
	c.Family, c.Type, c.Protocol = uint32(s.family), uint32(s.skType), uint32(s.protocol)
	so := s.Endpoint.SocketOptions()
	c.Mark = so.GetMark()
	c.BoundDevIf = uint32(so.GetBindToDevice())
	c.State = s.State()
	c.Sock = s.bpf
	if la, err := s.Endpoint.GetLocalAddress(); err == nil {
		c.SrcPort = uint32(la.Port)
		ipWords(la.Addr, s.family, &c.SrcIP4, &c.SrcIP6)
	}
	if ra, err := s.Endpoint.GetRemoteAddress(); err == nil {
		c.DstPort = bswap16(ra.Port)
		ipWords(ra.Addr, s.family, &c.DstIP4, &c.DstIP6)
	}
}

// bpfSockCreate runs the CGROUP_SOCK create programs of the creating task's
// cgroup over the new endpoint (inet_create, BPF_CGROUP_RUN_PROG_INET_SOCK):
// a deny is EPERM from socket(2). The writable fields are applied to the
// endpoint. bpf is nil for raw sockets, which have no cookie or uid.
func bpfSockCreate(t *kernel.Task, ep tcpip.Endpoint, bpf *ebpfhooks.SockState, family int, skType linux.SockType, protocol int) *syserr.Error {
	rt := runtimeFor(ebpf.CGROUP_INET_SOCK_CREATE)
	if rt == nil {
		return nil
	}
	var cg ebpfhooks.Cgroup
	if bpf != nil {
		cg = bpf.Cgroup()
	} else if c := t.Cgroup2(); c != nil {
		cg = c
	}
	if cg == nil {
		return nil
	}
	cx := &ebpfhooks.SockCtx{Family: uint32(family), Type: uint32(skType), Protocol: uint32(protocol), State: tcpClose, Sock: bpf}
	cx.SetClock(rt.runner.Clock())
	setBPFTask(t, cx)
	v := rt.runner.RunCgroup(ebpf.CGROUP_INET_SOCK_CREATE, cg, cx, 0)
	if !v.Allowed() {
		return bpfError(v.Retval)
	}
	if cx.BoundDevIf != 0 {
		ep.SocketOptions().SetBindToDevice(int32(cx.BoundDevIf))
	}
	if cx.Mark != 0 {
		ep.SocketOptions().SetMark(cx.Mark)
	}
	return nil
}

// bpfRelease runs the release programs (inet_release,
// BPF_CGROUP_RUN_PROG_INET_SOCK_RELEASE); the result is ignored.
func (s *sock) bpfRelease(ctx context.Context) {
	rt := s.hookRT(ebpf.CGROUP_INET_SOCK_RELEASE)
	if rt == nil {
		return
	}
	cx := &ebpfhooks.SockCtx{}
	s.fillBPFSock(cx)
	cx.SetClock(rt.runner.Clock())
	setBPFTask(kernel.TaskFromContext(ctx), cx)
	rt.runner.RunCgroup(ebpf.CGROUP_INET_SOCK_RELEASE, s.bpf.Cgroup(), cx, 0)
}

// runSockAddr runs the sock_addr programs of at over a copy of the sockaddr
// bytes addr (read as far as they go, zero-padded: programs read the family
// and port of a short address) and returns the possibly rewritten bytes,
// addr itself if no program changed it.
func (s *sock) runSockAddr(t *kernel.Task, rt *bpfRuntime, at ebpf.CgroupAttachType, addr []byte) ([]byte, ebpfhooks.Verdict) {
	var buf [sockAddrBufLen]byte
	copy(buf[:], addr)
	le := binary.LittleEndian
	cx := &ebpfhooks.SockAddrCtx{
		UserFamily: uint32(le.Uint16(buf[0:])),
		UserPort:   uint32(le.Uint16(buf[2:])),
		UserIP4:    le.Uint32(buf[4:]),
		Family:     uint32(s.family),
		Type:       uint32(s.skType),
		Protocol:   uint32(s.protocol),
	}
	for i := range cx.UserIP6 {
		cx.UserIP6[i] = le.Uint32(buf[8+4*i:])
	}
	s.fillBPFSock(&cx.Sk)
	cx.SetClock(rt.runner.Clock())
	setBPFTask(t, cx)
	v := rt.runner.RunCgroup(at, s.bpf.Cgroup(), cx, 0)

	nb := buf
	le.PutUint16(nb[2:], uint16(cx.UserPort))
	le.PutUint32(nb[4:], cx.UserIP4)
	for i, w := range cx.UserIP6 {
		le.PutUint32(nb[8+4*i:], w)
	}
	if nb == buf {
		return addr, v
	}
	out := append([]byte(nil), addr...)
	copy(out, nb[:])
	return out, v
}

// sockAddrAttach picks the attach type of a family's hook.
func (s *sock) sockAddrAttach(at4, at6 ebpf.CgroupAttachType) ebpf.CgroupAttachType {
	if s.family == linux.AF_INET {
		return at4
	}
	return at6
}

// bpfBind runs INET4/6_BIND before the bind's own checks, after the length
// check (inet_bind_sk): the program may rewrite the address; a deny is EPERM.
func (s *sock) bpfBind(t *kernel.Task, sockaddr []byte) ([]byte, *syserr.Error) {
	at := s.sockAddrAttach(ebpf.CGROUP_INET4_BIND, ebpf.CGROUP_INET6_BIND)
	rt := s.hookRT(at)
	if rt == nil {
		return sockaddr, nil
	}
	out, v := s.runSockAddr(t, rt, at, sockaddr)
	if !v.Allowed() {
		return sockaddr, bpfError(v.Retval)
	}
	return out, nil
}

// bpfConnect runs INET4/6_CONNECT (the protocols' pre_connect), for the first
// connect only: not for AF_UNSPEC (a disconnect) nor a stream socket that is
// already connecting or connected.
func (s *sock) bpfConnect(t *kernel.Task, sockaddr []byte) ([]byte, *syserr.Error) {
	at := s.sockAddrAttach(ebpf.CGROUP_INET4_CONNECT, ebpf.CGROUP_INET6_CONNECT)
	rt := s.hookRT(at)
	if rt == nil || len(sockaddr) < 2 || binary.LittleEndian.Uint16(sockaddr) == linux.AF_UNSPEC {
		return sockaddr, nil
	}
	if s.skType == linux.SOCK_STREAM {
		switch tcp.EndpointState(s.Endpoint.State()) {
		case tcp.StateInitial, tcp.StateBound, tcp.StateError, tcp.StateClose:
		default:
			return sockaddr, nil
		}
	}
	if len(sockaddr) < s.minSockAddrLen() {
		return sockaddr, syserr.ErrInvalidArgument
	}
	out, v := s.runSockAddr(t, rt, at, sockaddr)
	if !v.Allowed() {
		return sockaddr, bpfError(v.Retval)
	}
	return out, nil
}

// bpfSendTo runs UDP4/6_SENDMSG for a datagram sent with an address (only
// then: udp_sendmsg skips it for a connected socket without one). A program
// that leaves port 0 gives EINVAL, as Linux.
func (s *sock) bpfSendTo(t *kernel.Task, to []byte) ([]byte, *syserr.Error) {
	if s.bpf == nil || s.skType != linux.SOCK_DGRAM || s.protocol != unix.IPPROTO_UDP || len(to) < 2 {
		return to, nil
	}
	var at ebpf.CgroupAttachType
	switch binary.LittleEndian.Uint16(to) {
	case linux.AF_INET:
		at = ebpf.CGROUP_UDP4_SENDMSG
	case linux.AF_INET6:
		at = ebpf.CGROUP_UDP6_SENDMSG
	default:
		return to, nil
	}
	rt := s.hookRT(at)
	if rt == nil {
		return to, nil
	}
	if len(to) < linux.SockAddrInetSize || (at == ebpf.CGROUP_UDP6_SENDMSG && len(to) < linux.SockAddrInet6Size) {
		return to, syserr.ErrInvalidArgument
	}
	out, v := s.runSockAddr(t, rt, at, to)
	if !v.Allowed() {
		return to, bpfError(v.Retval)
	}
	if binary.LittleEndian.Uint16(out[2:]) == 0 {
		return to, syserr.ErrInvalidArgument
	}
	if at == ebpf.CGROUP_UDP6_SENDMSG && isV4Mapped(out[8:24]) && !isV4Mapped(to[8:24]) {
		return to, syserr.ErrNotSupported
	}
	return out, nil
}

func isV4Mapped(b []byte) bool {
	return len(b) >= 16 && bytes.Equal(b[:10], make([]byte, 10)) && b[10] == 0xff && b[11] == 0xff
}

// bpfRewriteAddr runs a sock_addr hook whose result is ignored (verifier
// range 1..1: UDP recvmsg, getsockname, getpeername) over a reported address
// and returns the possibly rewritten one.
func (s *sock) bpfRewriteAddr(t *kernel.Task, at ebpf.CgroupAttachType, a linux.SockAddr) linux.SockAddr {
	if s.bpf == nil || a == nil {
		return a
	}
	rt := s.hookRT(at)
	if rt == nil {
		return a
	}
	buf := make([]byte, a.SizeBytes())
	a.MarshalBytes(buf)
	out, _ := s.runSockAddr(t, rt, at, buf)
	if bytes.Equal(out, buf) {
		return a
	}
	switch v := a.(type) {
	case *linux.SockAddrInet:
		n := *v
		n.UnmarshalBytes(out)
		return &n
	case *linux.SockAddrInet6:
		n := *v
		n.UnmarshalBytes(out)
		return &n
	}
	return a
}

// bpfRecvAddr is UDP4/6_RECVMSG over the source address recvmsg reports
// (udp_recvmsg, only when the caller asked for the address).
func (s *sock) bpfRecvAddr(ctx context.Context, a linux.SockAddr) linux.SockAddr {
	if s.bpf == nil || s.protocol != unix.IPPROTO_UDP {
		return a
	}
	return s.bpfRewriteAddr(kernel.TaskFromContext(ctx), s.sockAddrAttach(ebpf.CGROUP_UDP4_RECVMSG, ebpf.CGROUP_UDP6_RECVMSG), a)
}

// bpfNameAddr is INET4/6_GETSOCKNAME or _GETPEERNAME (inet_getname).
func (s *sock) bpfNameAddr(t *kernel.Task, peer bool, a linux.SockAddr) linux.SockAddr {
	if s.bpf == nil {
		return a
	}
	var at ebpf.CgroupAttachType
	switch {
	case peer && s.family == linux.AF_INET:
		at = ebpf.CGROUP_INET4_GETPEERNAME
	case peer:
		at = ebpf.CGROUP_INET6_GETPEERNAME
	case s.family == linux.AF_INET:
		at = ebpf.CGROUP_INET4_GETSOCKNAME
	default:
		at = ebpf.CGROUP_INET6_GETSOCKNAME
	}
	return s.bpfRewriteAddr(t, at, a)
}

// maxSockoptBuf is the largest optval a program sees (PAGE_SIZE).
const maxSockoptBuf = hostarch.PageSize

// SetSockOpt implements the linux syscall setsockopt(2) for sockets backed by
// tcpip.Endpoint, with the CGROUP_SETSOCKOPT programs of the socket's cgroup
// (__cgroup_bpf_run_filter_setsockopt) in front.
func (s *sock) SetSockOpt(t *kernel.Task, level int, name int, optVal []byte) *syserr.Error {
	rt := s.hookRT(ebpf.CGROUP_SETSOCKOPT)
	if rt == nil {
		return s.setSockOpt(t, level, name, optVal)
	}
	cg := s.bpf.Cgroup()
	maxOptlen := min(max(16, len(optVal)), maxSockoptBuf)
	cx := &ebpfhooks.SockoptCtx{Level: int32(level), Optname: int32(name), Optlen: int32(len(optVal))}
	needs := ebpfhooks.NeedsOptval(cg, ebpf.CGROUP_SETSOCKOPT)
	if needs {
		cx.Optval = make([]byte, maxOptlen)
		copy(cx.Optval, optVal)
	}
	s.fillBPFSock(&cx.Sk)
	cx.SetClock(rt.runner.Clock())
	setBPFTask(t, cx)
	v := rt.runner.RunCgroup(ebpf.CGROUP_SETSOCKOPT, cg, cx, 0)
	if v.Retval < 0 {
		return bpfError(v.Retval)
	}
	switch {
	case cx.Optlen == -1:
		// The program handled it: bypass the kernel.
		return nil
	case int(cx.Optlen) > maxOptlen || cx.Optlen < -1:
		if len(optVal) > maxSockoptBuf && cx.Optlen >= 0 {
			// The program's buffer is capped below the option: ignore it.
			return s.setSockOpt(t, level, name, optVal)
		}
		return syserr.ErrBadAddress
	}
	level, name = int(cx.Level), int(cx.Optname)
	data := optVal
	if n := int(cx.Optlen); n != 0 {
		switch {
		case needs:
			data = cx.Optval[:n]
		case n != len(optVal):
			// optlen changed without the program touching the buffer: the
			// original bytes, zero-padded or cut.
			data = make([]byte, n)
			copy(data, optVal)
		}
	}
	return s.setSockOpt(t, level, name, data)
}

// GetSockOpt implements the linux syscall getsockopt(2) for sockets backed by
// tcpip.Endpoint, with the CGROUP_GETSOCKOPT programs of the socket's cgroup
// (__cgroup_bpf_run_filter_getsockopt) after it: they see the kernel's value
// and result and may replace both.
func (s *sock) GetSockOpt(t *kernel.Task, level, name int, outPtr hostarch.Addr, outLen int) (marshal.Marshallable, *syserr.Error) {
	v, err := s.getSockOpt(t, level, name, outPtr, outLen)
	rt := s.hookRT(ebpf.CGROUP_GETSOCKOPT)
	if rt == nil {
		return v, err
	}
	cg := s.bpf.Cgroup()
	maxOptlen := min(outLen, maxSockoptBuf)
	cx := &ebpfhooks.SockoptCtx{Level: int32(level), Optname: int32(name)}
	var raw []byte // the kernel's value, marshalled on demand
	kernelVal := func() []byte {
		if raw == nil && err == nil {
			raw = make([]byte, v.SizeBytes())
			v.MarshalBytes(raw)
		}
		return raw
	}
	var initRet int32
	origLen := outLen
	if err != nil {
		initRet = -int32(err.ToLinux())
	} else {
		origLen = min(outLen, v.SizeBytes())
	}
	cx.Optlen = int32(origLen)
	needs := ebpfhooks.NeedsOptval(cg, ebpf.CGROUP_GETSOCKOPT)
	if needs {
		cx.Optval = make([]byte, maxOptlen)
		if err == nil {
			copy(cx.Optval, kernelVal()[:origLen])
		}
	}
	s.fillBPFSock(&cx.Sk)
	cx.SetClock(rt.runner.Clock())
	setBPFTask(t, cx)
	res := rt.runner.RunCgroup(ebpf.CGROUP_GETSOCKOPT, cg, cx, initRet)
	if res.Retval < 0 {
		if err != nil && res.Retval == initRet {
			return nil, err
		}
		return nil, bpfError(res.Retval)
	}
	if outPtr != 0 && (int(cx.Optlen) > maxOptlen || cx.Optlen < 0) {
		if origLen > maxSockoptBuf && cx.Optlen >= 0 {
			return v, err
		}
		return nil, syserr.ErrBadAddress
	}
	n := int(cx.Optlen)
	if n == 0 {
		if err != nil {
			empty := primitive.ByteSlice(nil)
			return &empty, nil
		}
		return v, nil
	}
	if !needs && err == nil && n == origLen {
		return v, nil
	}
	data := make([]byte, n)
	if needs {
		copy(data, cx.Optval[:n])
	} else if err == nil {
		copy(data, kernelVal())
	}
	out := primitive.ByteSlice(data)
	return &out, nil
}
