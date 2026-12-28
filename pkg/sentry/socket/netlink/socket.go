// Copyright 2018 The gVisor Authors.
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

// Package netlink provides core functionality for netlink sockets.
package netlink

import (
	"fmt"
	"io"
	"math"
	"math/bits"
	"strconv"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/linux/errno"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/marshal"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/ebpfhooks"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/socket"
	"gvisor.dev/gvisor/pkg/sentry/socket/control"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/port"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

const sizeOfInt32 int = 4

const (
	// minBufferSize is the smallest size of a send buffer.
	minSendBufferSize = 4 << 10 // 4096 bytes.

	// defaultSendBufferSize is the default size for the send buffer.
	defaultSendBufferSize = 16 * 1024

	// maxBufferSize is the largest size a send buffer can grow to.
	maxSendBufferSize = 4 << 20 // 4MB
)

var errNoFilter = syserr.New("no filter attached", errno.ENOENT)

// Socket is the base socket type for netlink sockets.
//
// This implementation only supports userspace sending and receiving messages
// to/from the kernel.
//
// Socket implements socket.Socket and transport.Credentialer.
//
// +stateify savable
type Socket struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.LockFD
	socket.SendReceiveTimeout

	// ports provides netlink port allocation.
	ports *port.Manager

	// protocol is the netlink protocol implementation.
	protocol Protocol

	// skType is the socket type. This is either SOCK_DGRAM or SOCK_RAW for
	// netlink sockets.
	skType linux.SockType

	// ep is a datagram unix endpoint used to buffer messages sent from the
	// kernel to userspace. RecvMsg reads messages from this endpoint.
	ep transport.Endpoint

	// connection is the kernel's connection to ep, used to write messages
	// sent to userspace.
	connection transport.Sender

	// netns is the network namespace associated with the socket.
	// A netlink socket is immutably bound to a network namespace.
	netns *inet.Namespace

	// groups is a bitmap of the set of multicast groups this socket is bound to.
	// Writing to it requires the per-netns table lock to be held, reading it does not.
	groups atomicbitops.Uint64

	// boolOpts holds the boolean SOL_NETLINK options set on the socket, one
	// bit per option number. Linux keeps them as flags on the socket and
	// only a few change behavior; we store them so setsockopt/getsockopt
	// round-trip.
	boolOpts atomicbitops.Uint32

	// timestamp is the SO_TIMESTAMP (1) or SO_TIMESTAMPNS (2) setting, 0 if
	// neither. Linux keeps both in one flag pair. Netlink receive never
	// attaches a timestamp, so it is only stored for getsockopt.
	timestamp atomicbitops.Uint32

	// mu protects the fields below. In lock order it follows the per-netns multicast
	// table lock.
	mu sync.Mutex `state:"nosave"`

	// bound indicates that portid is valid.
	// +checklocks:mu
	bound bool

	// portID is the port ID allocated for this socket.
	// +checklocks:mu
	portID int32

	// sendBufferSize is the send buffer "size". We don't actually have a
	// fixed buffer but only consume this many bytes.
	// +checklocks:mu
	sendBufferSize uint32

	// filter indicates that this socket has a BPF filter "installed".
	//
	// TODO(gvisor.dev/issue/1119): We don't actually support filtering,
	// this is just bookkeeping for tracking add/remove.
	// +checklocks:mu
	filter bool

	// bpf is the SO_ATTACH_BPF filter (ADR 0079), with --ebpf only. It runs on
	// every datagram delivered to the socket (sk_filter in af_netlink.c).
	bpf ebpfhooks.SocketFilter `state:"nosave"`
}

var _ socket.Socket = (*Socket)(nil)
var _ transport.Credentialer = (*Socket)(nil)
var _ inet.NetlinkSocket = (*Socket)(nil)

// New creates a new Socket.
// +checklocksignore: we don't have to hold locks during initialization.
func New(t *kernel.Task, skType linux.SockType, protocol Protocol) (*Socket, *syserr.Error) {
	// Datagram endpoint used to buffer kernel -> user messages.
	ep := transport.NewConnectionless(t)

	// Bind the endpoint for good measure so we can connect to it. The
	// bound address will never be exposed.
	if err := ep.Bind(transport.Address{Addr: "dummy"}); err != nil {
		ep.Close(t)
		return nil, err
	}

	// Create a connection from which the kernel can write messages.
	connection, err := ep.(transport.BoundEndpoint).UnidirectionalConnect(t)
	if err != nil {
		ep.Close(t)
		return nil, err
	}

	fd := &Socket{
		ports:          t.Kernel().NetlinkPorts(),
		protocol:       protocol,
		skType:         skType,
		ep:             ep,
		connection:     connection,
		sendBufferSize: defaultSendBufferSize,
		netns:          t.GetNetworkNamespace(),
	}
	fd.LockFD.Init(&vfs.FileLocks{})
	return fd, nil
}

// Stack returns the network stack associated with the socket.
func (s *Socket) Stack() inet.Stack {
	return s.netns.Stack()
}

// StrictCheck reports whether the socket set NETLINK_GET_STRICT_CHK
// (NETLINK_DUMP_STRICT_CHK here): requests are validated and dumps filtered
// by their attributes.
func (s *Socket) StrictCheck() bool {
	return s.boolOpts.Load()&(1<<linux.NETLINK_DUMP_STRICT_CHK) != 0
}

// NetworkNamespace returns the network namespace associated with the socket.
func (s *Socket) NetworkNamespace() *inet.Namespace {
	return s.netns
}

// Release implements vfs.FileDescriptionImpl.Release.
// +checklocksignore: we don't have to hold locks during Release.
func (s *Socket) Release(ctx context.Context) {
	if s.groups.Load() != 0 {
		s.netns.NetlinkMcastTable().WithTableLocked(func() {
			s.netns.NetlinkMcastTable().RemoveSocket(s)
		})
	}

	t := kernel.TaskFromContext(ctx)
	t.Kernel().DeleteSocket(&s.vfsfd)
	s.bpf.Release()
	s.connection.Release(ctx)
	s.ep.Close(ctx)

	if s.bound {
		s.ports.Release(s.protocol.Protocol(), s.portID)
	}
	s.netns.DecRef(ctx)
}

// Epollable implements FileDescriptionImpl.Epollable.
func (s *Socket) Epollable() bool {
	return true
}

// Ioctl implements vfs.FileDescriptionImpl.
func (*Socket) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	// TODO(b/68878065): no ioctls supported.
	return 0, linuxerr.ENOTTY
}

// PRead implements vfs.FileDescriptionImpl.
func (s *Socket) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	return 0, linuxerr.ESPIPE
}

// Read implements vfs.FileDescriptionImpl.
func (s *Socket) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	// All flags other than RWF_NOWAIT should be ignored.
	// TODO(gvisor.dev/issue/2601): Support RWF_NOWAIT.
	if opts.Flags != 0 {
		return 0, linuxerr.EOPNOTSUPP
	}

	if dst.NumBytes() == 0 {
		return 0, nil
	}
	r := unix.EndpointReader{
		Endpoint: s.ep,
	}
	n, err := dst.CopyOutFrom(ctx, &r)
	if r.Notify != nil {
		r.Notify()
	}
	return n, err
}

// PWrite implements vfs.FileDescriptionImpl.
func (s *Socket) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	return 0, linuxerr.ESPIPE
}

// Write implements vfs.FileDescriptionImpl.
func (s *Socket) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	// All flags other than RWF_NOWAIT should be ignored.
	// TODO(gvisor.dev/issue/2601): Support RWF_NOWAIT.
	if opts.Flags != 0 {
		return 0, linuxerr.EOPNOTSUPP
	}

	n, err := s.sendMsg(ctx, src, nil, 0, socket.ControlMessages{})
	return int64(n), err.ToError()
}

// Readiness implements waiter.Waitable.Readiness.
func (s *Socket) Readiness(mask waiter.EventMask) waiter.EventMask {
	// ep holds messages to be read and thus handles EventIn readiness.
	ready := s.ep.Readiness(mask)

	if mask&waiter.WritableEvents != 0 {
		// sendMsg handles messages synchronously and is thus always
		// ready for writing.
		ready |= waiter.WritableEvents
	}

	return ready
}

// EventRegister implements waiter.Waitable.EventRegister.
func (s *Socket) EventRegister(e *waiter.Entry) error {
	return s.ep.EventRegister(e)
	// Writable readiness never changes, so no registration is needed.
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (s *Socket) EventUnregister(e *waiter.Entry) {
	s.ep.EventUnregister(e)
}

// Passcred implements transport.Credentialer.Passcred.
func (s *Socket) Passcred() bool {
	return s.ep.SocketOptions().GetPassCred()
}

// ConnectedPasscred implements transport.Credentialer.ConnectedPasscred.
func (s *Socket) ConnectedPasscred() bool {
	// This socket is connected to the kernel, which doesn't need creds.
	//
	// This is arbitrary, as ConnectedPasscred on this type has no callers.
	return false
}

// ExtractSockAddr extracts the SockAddrNetlink from b.
func ExtractSockAddr(b []byte) (*linux.SockAddrNetlink, *syserr.Error) {
	if len(b) < linux.SockAddrNetlinkSize {
		return nil, syserr.ErrBadAddress
	}

	var sa linux.SockAddrNetlink
	sa.UnmarshalUnsafe(b)

	if sa.Family != linux.AF_NETLINK {
		return nil, syserr.ErrInvalidArgument
	}

	return &sa, nil
}

// bindPortLocked binds this socket to a port, preferring 'port' if it is available.
//
// port of 0 defaults to the ThreadGroup ID.
//
// +checklocks:s.mu
func (s *Socket) bindPortLocked(t *kernel.Task, port int32) *syserr.Error {
	if s.bound {
		// Re-binding is only allowed if the port doesn't change.
		if port != s.portID {
			return syserr.ErrInvalidArgument
		}

		return nil
	}

	if port == 0 {
		port = int32(t.ThreadGroup().ID())
	}
	port, ok := s.ports.Allocate(s.protocol.Protocol(), port)
	if !ok {
		return syserr.ErrBusy
	}

	s.portID = port
	s.bound = true
	return nil
}

func (s *Socket) checkMcastSupport() *syserr.Error {
	// Only the protocols with groups implemented here support multicast.
	if s.maxGroups() == 0 {
		return syserr.ErrNotSupported
	}
	return nil
}

// maxGroups returns the number of multicast groups of the socket's protocol. Linux
// netlink_kernel_create rounds the group count up to 32, which is why uevent (one
// kernel group) has 32.
func (s *Socket) maxGroups() uint32 {
	switch s.Protocol() {
	case linux.NETLINK_ROUTE:
		return linux.RTNLGRP_MAX
	case linux.NETLINK_KOBJECT_UEVENT:
		return 32
	}
	return 0
}

// checkGroupAllowed applies the per-group bind hook. Both route and uevent set
// NL_CFG_F_NONROOT_RECV, so anyone may join; rtnetlink_bind (net/core/rtnetlink.c)
// restricts the multicast routing groups.
func (s *Socket) checkGroupAllowed(ctx context.Context, group uint32) *syserr.Error {
	if s.Protocol() == linux.NETLINK_ROUTE &&
		(group == linux.RTNLGRP_IPV4_MROUTE_R || group == linux.RTNLGRP_IPV6_MROUTE_R) &&
		!s.netns.HasCapability(ctx, linux.CAP_NET_ADMIN) {
		return syserr.ErrNotPermitted
	}
	return nil
}

// joinGroups implements bind(2)'s nl_groups: it replaces the first 32 groups.
//
// preconditions: the netlink multicast table is locked.
func (s *Socket) joinGroups(ctx context.Context, groups uint32) *syserr.Error {
	if err := s.checkMcastSupport(); err != nil {
		return err
	}
	for g := uint32(1); g <= 32; g++ {
		if groups&(1<<(g-1)) == 0 {
			continue
		}
		if err := s.checkGroupAllowed(ctx, g); err != nil {
			return err
		}
	}

	oldGroups := s.groups.Load()
	newGroups := oldGroups&^0xffffffff | uint64(groups)
	s.groups.Store(newGroups)
	if oldGroups == 0 && newGroups != 0 {
		s.netns.NetlinkMcastTable().AddSocket(s)
	} else if oldGroups != 0 && newGroups == 0 {
		s.netns.NetlinkMcastTable().RemoveSocket(s)
	}
	return nil
}

// preconditions: the netlink multicast table is locked.
func (s *Socket) joinGroup(ctx context.Context, group uint32) *syserr.Error {
	if err := s.checkMcastSupport(); err != nil {
		return err
	}
	if group == 0 || group > s.maxGroups() {
		return syserr.ErrInvalidArgument
	}
	if err := s.checkGroupAllowed(ctx, group); err != nil {
		return err
	}

	oldGroups := s.groups.Load()
	s.groups.Store(oldGroups | uint64(1)<<(group-1))
	if oldGroups == 0 {
		s.netns.NetlinkMcastTable().AddSocket(s)
	}
	return nil
}

// preconditions: the netlink multicast table is locked.
func (s *Socket) leaveGroup(group uint32) *syserr.Error {
	if err := s.checkMcastSupport(); err != nil {
		return err
	}
	if group == 0 || group > s.maxGroups() {
		return syserr.ErrInvalidArgument
	}

	s.groups.Store(s.groups.Load() &^ (uint64(1) << (group - 1)))
	if s.groups.Load() == 0 {
		s.netns.NetlinkMcastTable().RemoveSocket(s)
	}
	return nil
}

// Protocol implements inet.NetlinkSocket.Protocol.
func (s *Socket) Protocol() int {
	return s.protocol.Protocol()
}

// Groups implements inet.NetlinkSocket.Groups.
func (s *Socket) Groups() uint64 {
	return s.groups.Load()
}

// HandleInterfaceChangeEvent implements inet.NetlinkSocket.HandleInterfaceChangeEvent.
func (s *Socket) HandleInterfaceChangeEvent(ctx context.Context, idx int32, i inet.Interface) {
	routeProtocol, ok := s.protocol.(RouteProtocol)
	if !ok {
		panic(fmt.Sprintf("Non-ROUTE netlink socket (protocol %d) cannot handle interface events", s.Protocol()))
	}

	// Multicast messages from the kernel leave hdr->nlmsg_pid at 0.
	ms := nlmsg.NewMessageSet(0 /*portID*/, 0 /*seq*/)
	routeProtocol.AddNewLinkMessage(ms, idx, i)
	s.SendResponse(ctx, ms)
}

// HandleInterfaceDeleteEvent implements inet.NetlinkSocket.HandleInterfaceDeleteEvent.
func (s *Socket) HandleInterfaceDeleteEvent(ctx context.Context, idx int32, i inet.Interface) {
	routeProtocol, ok := s.protocol.(RouteProtocol)
	if !ok {
		panic(fmt.Sprintf("Non-ROUTE netlink socket (protocol %d) cannot handle interface events", s.Protocol()))
	}

	// Multicast messages from the kernel leave hdr->nlmsg_pid at 0.
	ms := nlmsg.NewMessageSet(0 /*portID*/, 0 /*seq*/)
	routeProtocol.AddDelLinkMessage(ms, idx, i)
	s.SendResponse(ctx, ms)
}

// HandleAddressEvent implements inet.NetlinkSocket.HandleAddressEvent.
func (s *Socket) HandleAddressEvent(ctx context.Context, idx int32, i inet.Interface, a inet.InterfaceAddr, added bool) {
	routeProtocol, ok := s.protocol.(RouteProtocol)
	if !ok {
		panic(fmt.Sprintf("Non-ROUTE netlink socket (protocol %d) cannot handle address events", s.Protocol()))
	}

	typ := uint16(linux.RTM_NEWADDR)
	if !added {
		typ = linux.RTM_DELADDR
	}
	// IPv4 notifications carry the requester's port ID and sequence number
	// (rtmsg_ifa); IPv6 notifications leave both 0 (inet6_ifa_notify).
	var origin inet.NetlinkOrigin
	if a.Family == linux.AF_INET {
		origin = inet.NetlinkOriginFromContext(ctx)
	}
	ms := nlmsg.NewMessageSet(origin.PortID, origin.Seq)
	routeProtocol.AddAddrMessage(ms, typ, idx, i, a)
	s.SendResponse(ctx, ms)
}

// HandleRouteEvent implements inet.NetlinkSocket.HandleRouteEvent.
func (s *Socket) HandleRouteEvent(ctx context.Context, rt inet.Route, added bool, nlFlags uint16) {
	routeProtocol, ok := s.protocol.(RouteProtocol)
	if !ok {
		panic(fmt.Sprintf("Non-ROUTE netlink socket (protocol %d) cannot handle route events", s.Protocol()))
	}

	typ := uint16(linux.RTM_NEWROUTE)
	if !added {
		typ = linux.RTM_DELROUTE
	}
	origin := inet.NetlinkOriginFromContext(ctx)
	ms := nlmsg.NewMessageSet(origin.PortID, origin.Seq)
	routeProtocol.AddRouteMessage(ms, typ, nlFlags, rt, nil /* prefSrc */)
	s.SendResponse(ctx, ms)
}

// Bind implements socket.Socket.Bind.
func (s *Socket) Bind(t *kernel.Task, sockaddr []byte) *syserr.Error {
	a, err := ExtractSockAddr(sockaddr)
	if err != nil {
		return err
	}

	if a.Groups != 0 || s.groups.Load()&0xffffffff != 0 {
		var err *syserr.Error
		s.netns.NetlinkMcastTable().WithTableLocked(func() {
			err = s.joinGroups(t, a.Groups)
		})
		if err != nil {
			return err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bindPortLocked(t, int32(a.PortID))
}

// Connect implements socket.Socket.Connect.
func (s *Socket) Connect(t *kernel.Task, sockaddr []byte, blocking bool) *syserr.Error {
	a, err := ExtractSockAddr(sockaddr)
	if err != nil {
		return err
	}

	// No support for connecting to destination multicast groups yet.
	if a.Groups != 0 {
		return syserr.ErrPermissionDenied
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if a.PortID == 0 {
		// Netlink sockets default to connected to the kernel, but
		// connecting anyways automatically binds if not already bound.
		if !s.bound {
			// Pass port 0 to get an auto-selected port ID.
			return s.bindPortLocked(t, 0)
		}
		return nil
	}

	// We don't support non-kernel destination ports. Linux returns EPERM
	// if applications attempt to do this without NL_CFG_F_NONROOT_SEND, so
	// we emulate that.
	return syserr.ErrPermissionDenied
}

// Accept implements socket.Socket.Accept.
func (s *Socket) Accept(t *kernel.Task, peerRequested bool, flags int, blocking bool) (int32, linux.SockAddr, uint32, *syserr.Error) {
	// Netlink sockets never support accept.
	return 0, nil, 0, syserr.ErrNotSupported
}

// Listen implements socket.Socket.Listen.
func (s *Socket) Listen(t *kernel.Task, backlog int) *syserr.Error {
	// Netlink sockets never support listen.
	return syserr.ErrNotSupported
}

// Shutdown implements socket.Socket.Shutdown.
func (s *Socket) Shutdown(t *kernel.Task, how int) *syserr.Error {
	// Netlink sockets never support shutdown.
	return syserr.ErrNotSupported
}

// GetSockOpt implements socket.Socket.GetSockOpt.
func (s *Socket) GetSockOpt(t *kernel.Task, level int, name int, outPtr hostarch.Addr, _ int) (marshal.Marshallable, *syserr.Error) {
	switch level {
	case linux.SOL_SOCKET:
		switch name {
		case linux.SO_SNDBUF:
			s.mu.Lock()
			defer s.mu.Unlock()
			return primitive.AllocateInt32(int32(s.sendBufferSize)), nil

		case linux.SO_RCVBUF:
			// We don't have limit on receiving size.
			return primitive.AllocateInt32(math.MaxInt32), nil

		case linux.SO_PASSCRED:
			var passcred primitive.Int32
			if s.Passcred() {
				passcred = 1
			}
			return &passcred, nil

		case linux.SO_TIMESTAMP, linux.SO_TIMESTAMPNS:
			var v primitive.Int32
			if s.timestamp.Load() == timestampMode(name) {
				v = 1
			}
			return &v, nil

		case linux.SO_SNDTIMEO:
			sendTimeout := linux.NsecToTimeval(s.SendTimeout())
			return &sendTimeout, nil

		case linux.SO_RCVTIMEO:
			recvTimeout := linux.NsecToTimeval(s.RecvTimeout())
			return &recvTimeout, nil
		}
	case linux.SOL_NETLINK:
		switch name {
		case linux.NETLINK_LIST_MEMBERSHIPS:
			size := int((s.maxGroups() + 31) / 32 * 4)
			return &memberships{Uint64: primitive.Uint64(s.groups.Load()), size: size}, nil

		case linux.NETLINK_BROADCAST_ERROR,
			linux.NETLINK_CAP_ACK,
			linux.NETLINK_DUMP_STRICT_CHK,
			linux.NETLINK_EXT_ACK,
			linux.NETLINK_LISTEN_ALL_NSID,
			linux.NETLINK_NO_ENOBUFS,
			linux.NETLINK_PKTINFO:
			// Linux returns the flag as an int.
			var v primitive.Int32
			if s.boolOpts.Load()&(1<<uint(name)) != 0 {
				v = 1
			}
			return &v, nil
		}
	}
	// TODO(b/68878065): other sockopts are not supported.
	return nil, syserr.ErrProtocolNotAvailable
}

// timestampMode maps SO_TIMESTAMP and SO_TIMESTAMPNS to their Socket.timestamp value.
func timestampMode(name int) uint32 {
	if name == linux.SO_TIMESTAMPNS {
		return 2
	}
	return 1
}

// memberships is the NETLINK_LIST_MEMBERSHIPS result. As in Linux
// netlink_getsockopt, its length is the protocol's group count rounded up to
// whole uint32 words, and only the words that fit the user buffer are copied.
type memberships struct {
	primitive.Uint64
	size int
}

// SizeBytes implements marshal.Marshallable.SizeBytes, including nil receivers.
func (m *memberships) SizeBytes() int {
	if m == nil {
		return (*primitive.Uint64)(nil).SizeBytes()
	}
	return m.size
}

// CopyOutN implements marshal.Marshallable.CopyOutN.
func (m *memberships) CopyOutN(cc marshal.CopyContext, addr hostarch.Addr, limit int) (int, error) {
	var b [8]byte
	hostarch.ByteOrder.PutUint64(b[:], uint64(m.Uint64))
	n := min(limit/sizeOfInt32*sizeOfInt32, m.size)
	return cc.CopyOutBytes(addr, b[:n])
}

// SetSockOpt implements socket.Socket.SetSockOpt.
func (s *Socket) SetSockOpt(t *kernel.Task, level int, name int, opt []byte) *syserr.Error {
	switch level {
	case linux.SOL_SOCKET:
		switch name {
		case linux.SO_SNDBUF, linux.SO_SNDBUFFORCE:
			if len(opt) < sizeOfInt32 {
				return syserr.ErrInvalidArgument
			}
			size := hostarch.ByteOrder.Uint32(opt)
			if name == linux.SO_SNDBUFFORCE {
				// Not capped by wmem_max, but needs CAP_NET_ADMIN.
				if !s.netns.HasCapability(t, linux.CAP_NET_ADMIN) {
					return syserr.ErrNotPermitted
				}
				size = min(size, math.MaxInt32/2)
			} else if size > maxSendBufferSize {
				size = maxSendBufferSize
			}
			size = max(size, minSendBufferSize)
			s.mu.Lock()
			s.sendBufferSize = size
			s.mu.Unlock()
			return nil

		case linux.SO_RCVBUF, linux.SO_RCVBUFFORCE:
			if len(opt) < sizeOfInt32 {
				return syserr.ErrInvalidArgument
			}
			if name == linux.SO_RCVBUFFORCE && !s.netns.HasCapability(t, linux.CAP_NET_ADMIN) {
				return syserr.ErrNotPermitted
			}
			// We don't have limit on receiving size. So just accept anything as
			// valid for compatibility.
			return nil

		case linux.SO_PASSCRED:
			if len(opt) < sizeOfInt32 {
				return syserr.ErrInvalidArgument
			}
			passcred := hostarch.ByteOrder.Uint32(opt)

			s.ep.SocketOptions().SetPassCred(passcred != 0)
			return nil

		case linux.SO_ATTACH_BPF:
			// sk_attach_bpf, with --ebpf; without, as before (not available).
			if t.Kernel().EBPF() != nil {
				if len(opt) < sizeOfInt32 {
					return syserr.ErrInvalidArgument
				}
				return syserr.FromError(s.bpf.Attach(t, int32(hostarch.ByteOrder.Uint32(opt))))
			}

		case linux.SO_TIMESTAMP, linux.SO_TIMESTAMPNS:
			if len(opt) < sizeOfInt32 {
				return syserr.ErrInvalidArgument
			}
			if hostarch.ByteOrder.Uint32(opt) != 0 {
				s.timestamp.Store(timestampMode(name))
			} else {
				s.timestamp.Store(0)
			}
			return nil

		case linux.SO_ATTACH_FILTER:
			// TODO(gvisor.dev/issue/1119): We don't actually
			// support filtering. If this socket can't ever send
			// messages, then there is nothing to filter and we can
			// advertise support. Otherwise, be conservative and
			// return an error.
			if s.protocol.CanSend() {
				return syserr.ErrProtocolNotAvailable
			}

			s.mu.Lock()
			s.filter = true
			s.mu.Unlock()
			return nil

		case linux.SO_DETACH_FILTER:
			// SO_DETACH_BPF is the same option (sk_detach_filter).
			if s.bpf.Attached() {
				return syserr.FromError(s.bpf.Detach())
			}
			// TODO(gvisor.dev/issue/1119): See above.
			if s.protocol.CanSend() {
				return syserr.ErrProtocolNotAvailable
			}

			s.mu.Lock()
			filter := s.filter
			s.filter = false
			s.mu.Unlock()

			if !filter {
				return errNoFilter
			}

			return nil

		case linux.SO_SNDTIMEO:
			if len(opt) < linux.SizeOfTimeval {
				return syserr.ErrInvalidArgument
			}

			var v linux.Timeval
			v.UnmarshalBytes(opt)
			if v.Usec < 0 || v.Usec >= int64(time.Second/time.Microsecond) {
				return syserr.ErrDomain
			}
			s.SetSendTimeout(v.ToNsecCapped())
			return nil

		case linux.SO_RCVTIMEO:
			if len(opt) < linux.SizeOfTimeval {
				return syserr.ErrInvalidArgument
			}

			var v linux.Timeval
			v.UnmarshalBytes(opt)
			if v.Usec < 0 || v.Usec >= int64(time.Second/time.Microsecond) {
				return syserr.ErrDomain
			}
			s.SetRecvTimeout(v.ToNsecCapped())
			return nil
		}
	case linux.SOL_NETLINK:
		switch name {
		case linux.NETLINK_ADD_MEMBERSHIP:
			if len(opt) < sizeOfInt32 {
				return syserr.ErrInvalidArgument
			}
			group := hostarch.ByteOrder.Uint32(opt)
			var err *syserr.Error
			s.netns.NetlinkMcastTable().WithTableLocked(func() {
				err = s.joinGroup(t, group)
			})
			return err

		case linux.NETLINK_DROP_MEMBERSHIP:
			if len(opt) < sizeOfInt32 {
				return syserr.ErrInvalidArgument
			}
			group := hostarch.ByteOrder.Uint32(opt)
			var err *syserr.Error
			s.netns.NetlinkMcastTable().WithTableLocked(func() {
				err = s.leaveGroup(group)
			})
			return err

		case linux.NETLINK_BROADCAST_ERROR,
			linux.NETLINK_CAP_ACK,
			linux.NETLINK_DUMP_STRICT_CHK,
			linux.NETLINK_EXT_ACK,
			linux.NETLINK_LISTEN_ALL_NSID,
			linux.NETLINK_NO_ENOBUFS,
			linux.NETLINK_PKTINFO:
			// As in Linux netlink_setsockopt: an int, nonzero sets the
			// flag. The flags are recorded only; none of them changes
			// what the route protocol sends back (strict dump checking
			// and extended acks are optional refinements of replies we
			// already produce, and gVisor sends neither extack TLVs nor
			// broadcast errors).
			if len(opt) < sizeOfInt32 {
				return syserr.ErrInvalidArgument
			}
			bit := uint32(1) << uint(name)
			for {
				old := s.boolOpts.Load()
				nv := old &^ bit
				if hostarch.ByteOrder.Uint32(opt) != 0 {
					nv = old | bit
				}
				if s.boolOpts.CompareAndSwap(old, nv) {
					return nil
				}
			}
		}
	}

	// TODO(b/68878065): other sockopts are not supported.
	return syserr.ErrProtocolNotAvailable
}

// GetSockName implements socket.Socket.GetSockName.
func (s *Socket) GetSockName(t *kernel.Task) (linux.SockAddr, uint32, *syserr.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sa := &linux.SockAddrNetlink{
		Family: linux.AF_NETLINK,
		PortID: uint32(s.portID),
		Groups: uint32(s.groups.Load()),
	}
	return sa, uint32(sa.SizeBytes()), nil
}

// GetPeerName implements socket.Socket.GetPeerName.
func (s *Socket) GetPeerName(t *kernel.Task) (linux.SockAddr, uint32, *syserr.Error) {
	sa := &linux.SockAddrNetlink{
		Family: linux.AF_NETLINK,
		// TODO(b/68878065): Support non-kernel peers. For now the peer
		// must be the kernel.
		PortID: 0,
	}
	return sa, uint32(sa.SizeBytes()), nil
}

// GetPeerCreds implements socket.Socket.GetPeerCreds.
func (s *Socket) GetPeerCreds(t *kernel.Task) (marshal.Marshallable, *syserr.Error) {
	return nil, syserr.ErrNotSupported
}

// RecvMsg implements socket.Socket.RecvMsg.
func (s *Socket) RecvMsg(t *kernel.Task, dst usermem.IOSequence, flags int, haveDeadline bool, deadline ktime.Time, senderRequested bool, controlDataLen uint64) (int, int, linux.SockAddr, uint32, socket.ControlMessages, *syserr.Error) {
	from := &linux.SockAddrNetlink{
		Family: linux.AF_NETLINK,
		PortID: 0,
	}
	fromLen := uint32(from.SizeBytes())

	trunc := flags&linux.MSG_TRUNC != 0

	r := unix.EndpointReader{
		Ctx:      t,
		Endpoint: s.ep,
		Creds:    s.Passcred(),
		Peek:     flags&linux.MSG_PEEK != 0,
	}

	doRead := func() (int64, error) {
		return dst.CopyOutFrom(t, &r)
	}

	// If MSG_TRUNC is set with a zero byte destination then we still need
	// to read the message and discard it, or in the case where MSG_PEEK is
	// set, leave it be. In both cases the full message length must be
	// returned.
	if trunc && dst.Addrs.NumBytes() == 0 {
		doRead = func() (int64, error) {
			err := r.Truncate()
			// Always return zero for bytes read since the destination size is
			// zero.
			return 0, err
		}
	}

	if n, err := doRead(); err != linuxerr.ErrWouldBlock || flags&linux.MSG_DONTWAIT != 0 {
		var mflags int
		if n < int64(r.MsgSize) {
			mflags |= linux.MSG_TRUNC
		}
		if trunc {
			n = int64(r.MsgSize)
		}
		from.PortID, from.Groups = parseFrom(r.From.Addr)
		return int(n), mflags, from, fromLen, socket.ControlMessages{Unix: r.Control}, syserr.FromError(err)
	}

	// We'll have to block. Register for notification and keep trying to
	// receive all the data.
	e, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	if err := s.EventRegister(&e); err != nil {
		return 0, 0, from, fromLen, socket.ControlMessages{}, syserr.FromError(err)
	}
	defer s.EventUnregister(&e)

	for {
		if n, err := doRead(); err != linuxerr.ErrWouldBlock {
			var mflags int
			if n < int64(r.MsgSize) {
				mflags |= linux.MSG_TRUNC
			}
			if trunc {
				n = int64(r.MsgSize)
			}
			from.PortID, from.Groups = parseFrom(r.From.Addr)
			return int(n), mflags, from, fromLen, socket.ControlMessages{Unix: r.Control}, syserr.FromError(err)
		}

		if err := t.BlockWithDeadline(ch, haveDeadline, deadline); err != nil {
			if linuxerr.Equals(linuxerr.ETIMEDOUT, err) {
				return 0, 0, nil, 0, socket.ControlMessages{}, syserr.ErrTryAgain
			}
			return 0, 0, nil, 0, socket.ControlMessages{}, syserr.FromError(err)
		}
	}
}

// kernelSCM implements control.SCMCredentials with credentials that represent
// the kernel itself rather than a Task.
//
// +stateify savable
type kernelSCM struct{}

// Equals implements transport.CredentialsControlMessage.Equals.
func (kernelSCM) Equals(oc transport.CredentialsControlMessage) bool {
	_, ok := oc.(kernelSCM)
	return ok
}

// Credentials implements control.SCMCredentials.Credentials.
func (kernelSCM) Credentials(*kernel.Task) (kernel.ThreadID, auth.UID, auth.GID) {
	return 0, auth.RootUID, auth.RootGID
}

// kernelCreds is the concrete version of kernelSCM used in all creds.
var kernelCreds = &kernelSCM{}

func (s *Socket) sendBufs(ctx context.Context, bufs [][]byte, cms transport.ControlMessages, srcPort uint32) *syserr.Error {
	return s.sendBufsToGroup(ctx, bufs, cms, srcPort, 0 /* dstGroups */)
}

// sendBufsToGroup is sendBufs for a multicast message: dstGroups (the group
// as a bit mask) is what recvmsg reports in nl_groups.
func (s *Socket) sendBufsToGroup(ctx context.Context, bufs [][]byte, cms transport.ControlMessages, srcPort, dstGroups uint32) *syserr.Error {
	if s.bpf.Attached() {
		var keep bool
		if bufs, keep = s.runFilter(bufs); !keep {
			return nil
		}
	}
	addr := strconv.FormatUint(uint64(srcPort), 10)
	if dstGroups != 0 {
		addr += ":" + strconv.FormatUint(uint64(dstGroups), 10)
	}
	_, notify, err := s.connection.Send(ctx, bufs, cms, transport.Address{Addr: addr})
	// If the buffer is full, we simply drop messages, just like Linux.
	// TODO(b/456238795): Implement netlink ENOBUFS.
	if err != nil && err != syserr.ErrWouldBlock {
		return err
	}
	if notify {
		s.connection.NotifyDataReady()
	}
	return nil
}

// runFilter runs the socket's SO_ATTACH_BPF program over a datagram about to be
// queued, as sk_filter(sk, skb) does in netlink_unicast, do_one_broadcast and
// the dump paths: the program sees the message bytes from the first (no
// network header, protocol 0) and may drop the datagram or trim it, to at least
// one byte. It returns the datagram to queue, and false if it is dropped.
func (s *Socket) runFilter(bufs [][]byte) ([][]byte, bool) {
	r := ebpfhooks.SandboxRunner()
	if r == nil {
		return bufs, true
	}
	n := 0
	for _, b := range bufs {
		n += len(b)
	}
	msg := make([]byte, 0, n)
	for _, b := range bufs {
		msg = append(msg, b...)
	}
	pk := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(msg)})
	cx := ebpfhooks.NewSkbCtx(pk, nil, true, r.Clock())
	keep := s.bpf.Run(r, cx, n, 1)
	cx.Release()
	pk.DecRef()
	switch {
	case keep == 0:
		return nil, false
	case keep < n:
		return [][]byte{msg[:keep]}, true
	}
	return bufs, true
}

// HandleMulticast implements inet.NetlinkSocket.HandleMulticast: msg is a raw
// kernel-originated datagram (no nlmsghdr, as for uevents), credentials root/pid 0.
func (s *Socket) HandleMulticast(ctx context.Context, group int, msg []byte) {
	cms := transport.ControlMessages{Credentials: kernelCreds}
	s.sendBufsToGroup(ctx, [][]byte{msg}, cms, 0 /* srcPort */, 1<<(group-1))
}

// parseFrom splits the transport address sendBufsToGroup builds.
func parseFrom(addr string) (port, groups uint32) {
	portStr, groupStr, _ := strings.Cut(addr, ":")
	p, _ := strconv.ParseUint(portStr, 10, 32)
	g, _ := strconv.ParseUint(groupStr, 10, 32)
	return uint32(p), uint32(g)
}

// responseDatagramSize is the most message bytes one datagram of a response carries: Linux's NLMSG_GOODSIZE with 4 KiB
// pages (SKB_WITH_OVERHEAD(PAGE_SIZE), 4096 minus 320 for skb_shared_info), the size netlink_dump fills a datagram to for
// a reader that has not received with a larger buffer.
const responseDatagramSize = 3776

// responseDatagrams groups the messages of a response, in order, into datagrams of at most max bytes; a longer message
// gets a datagram of its own. One datagram for a whole dump was cut by a reader with a page-sized buffer (Go's
// syscall.NetlinkRIB), whose parse then failed with EINVAL (node net-network-create-netlink-dump).
func responseDatagrams(bufs [][]byte, max int) [][][]byte {
	var ds [][][]byte
	start, n := 0, 0
	for i, b := range bufs {
		if i > start && n+len(b) > max {
			ds = append(ds, bufs[start:i])
			start, n = i, 0
		}
		n += len(b)
	}
	if start < len(bufs) {
		ds = append(ds, bufs[start:])
	}
	return ds
}

// SendResponse sends the kernel's response messages in ms back to userspace.
func (s *Socket) SendResponse(ctx context.Context, ms *nlmsg.MessageSet) *syserr.Error {
	// Linux combines multiple netlink messages into a datagram, up to NLMSG_GOODSIZE bytes each.
	bufs := make([][]byte, 0, len(ms.Messages))
	for _, m := range ms.Messages {
		bufs = append(bufs, m.Finalize())
	}
	cms := transport.ControlMessages{
		Credentials: kernelCreds,
	}

	for _, d := range responseDatagrams(bufs, responseDatagramSize) {
		if err := s.sendBufs(ctx, d, cms, 0 /* srcPort */); err != nil {
			return err
		}
	}

	// N.B. multi-part messages should still send NLMSG_DONE even if
	// nlmsg.MessageSet contains no messages.
	//
	// N.B. NLMSG_DONE is always sent in a different datagram. See
	// net/netlink/af_netlink.c:netlink_dump.
	if ms.Multi {
		m := nlmsg.NewMessage(linux.NetlinkMessageHeader{
			Type:   linux.NLMSG_DONE,
			Flags:  linux.NLM_F_MULTI,
			Seq:    ms.Seq,
			PortID: uint32(ms.PortID),
		})

		// Add the dump_done_errno payload.
		m.Put(primitive.AllocateInt32(0))

		if err := s.sendBufs(ctx, [][]byte{m.Finalize()}, cms, 0 /* srcPort */); err != nil {
			return err
		}
	}

	return nil
}

// DumpErrorMessage adds an error message to the message set.
func DumpErrorMessage(hdr linux.NetlinkMessageHeader, ms *nlmsg.MessageSet, err *syserr.Error) {
	m := ms.AddMessage(linux.NetlinkMessageHeader{
		Type: linux.NLMSG_ERROR,
	})
	m.Put(&linux.NetlinkErrorMessage{
		Error:  int32(-err.ToLinux()),
		Header: hdr,
	})
	ms.ContainsError = true
}

// DumpAckMessage adds an ack message to the message set.
func DumpAckMessage(hdr linux.NetlinkMessageHeader, ms *nlmsg.MessageSet) {
	m := ms.AddMessage(linux.NetlinkMessageHeader{
		Type: linux.NLMSG_ERROR,
	})
	m.Put(&linux.NetlinkErrorMessage{
		Error:  0,
		Header: hdr,
	})
}

// ProcessMessages handles each message in buf, passing it to the protocol
// handler for final handling.
func (s *Socket) ProcessMessages(ctx context.Context, buf []byte) *syserr.Error {
	for len(buf) > 0 {
		msg, rest, ok := nlmsg.ParseMessage(buf)
		if !ok {
			// Linux ignores messages that are too short. See
			// net/netlink/af_netlink.c:netlink_rcv_skb.
			break
		}
		buf = rest
		hdr := msg.Header()

		// Ignore control messages.
		if hdr.Type < linux.NLMSG_MIN_TYPE {
			continue
		}

		ms := nlmsg.NewMessageSet(s.GetPortID(), hdr.Seq)
		if err := s.protocol.ProcessMessage(ctx, s, msg, ms); err != nil {
			DumpErrorMessage(hdr, ms, err)
		} else if hdr.Flags&linux.NLM_F_ACK == linux.NLM_F_ACK && !ms.Multi {
			// Linux does not ack a dump that started. See
			// net/netlink/af_netlink.c:netlink_rcv_skb.
			DumpAckMessage(hdr, ms)
		}

		if err := s.SendResponse(ctx, ms); err != nil {
			return err
		}
	}

	return nil
}

// sendMsg is the core of message send, used for SendMsg and Write.
func (s *Socket) sendMsg(ctx context.Context, src usermem.IOSequence, to []byte, flags int, controlMessages socket.ControlMessages) (int, *syserr.Error) {
	dstPort := int32(0)
	dstGroup := 0

	if len(to) != 0 {
		a, err := ExtractSockAddr(to)
		if err != nil {
			return 0, err
		}

		if a.Groups != 0 {
			// man 7 netlink: "Since Linux 2.6.13, messages can't be broadcast to multiple groups"
			// So we pick one like Linux.
			dstGroup = bits.TrailingZeros32(a.Groups) + 1
			if err := s.checkMcastSupport(); err != nil {
				return 0, err
			}
			if !s.netns.HasCapability(ctx, linux.CAP_NET_ADMIN) {
				return 0, syserr.ErrNotPermitted
			}
		}

		dstPort = int32(a.PortID)
	}

	if dstPort != 0 {
		// Non-kernel destinations not supported yet. Treat as if
		// NL_CFG_F_NONROOT_SEND is not set.
		return 0, syserr.ErrPermissionDenied
	}

	s.mu.Lock()
	// An unbound socket has a port ID defaulted to 0. If it has not yet been bound,
	// bind it to assign it a unique port ID.
	// From net/netlink/af_netlink.c:netlink_sendmsg
	if !s.bound {
		s.bindPortLocked(kernel.TaskFromContext(ctx), 0)
	}

	// For simplicity, and consistency with Linux, we copy in the entire
	// message up front.
	if src.NumBytes() > int64(s.sendBufferSize) {
		s.mu.Unlock()
		return 0, syserr.ErrMessageTooLong
	}
	s.mu.Unlock()

	buf := make([]byte, src.NumBytes())
	n, err := src.CopyIn(ctx, buf)
	// io.EOF can be only returned if src is a file, this means that
	// sendMsg is called from splice and the error has to be ignored in
	// this case.
	if err == io.EOF {
		err = nil
	}
	if err != nil {
		// Don't partially consume messages.
		return 0, syserr.FromError(err)
	}

	if dstGroup != 0 {
		s.netns.NetlinkMcastTable().ForEachMcastSock(s.Protocol(), dstGroup, func(ns inet.NetlinkSocket) {
			if ns.(*Socket) == s {
				return
			}
			cms := transport.ControlMessages{
				Credentials: control.MakeCreds(kernel.TaskFromContext(ctx)),
			}
			ns.(*Socket).sendBufsToGroup(ctx, [][]byte{buf}, cms, uint32(s.GetPortID()), 1<<(dstGroup-1))
		})
	}
	// Because we ensure the kernel is the only valid port destination,
	// we can start processing here.
	if err := s.protocol.Receive(ctx, s, buf); err != nil {
		return 0, err
	}

	return n, nil
}

// SendMsg implements socket.Socket.SendMsg.
func (s *Socket) SendMsg(t *kernel.Task, src usermem.IOSequence, to []byte, flags int, haveDeadline bool, deadline ktime.Time, controlMessages socket.ControlMessages) (int, *syserr.Error) {
	return s.sendMsg(t, src, to, flags, controlMessages)
}

// State implements socket.Socket.State.
func (s *Socket) State() uint32 {
	return s.ep.State()
}

// Type implements socket.Socket.Type.
func (s *Socket) Type() (family int, skType linux.SockType, protocol int) {
	return linux.AF_NETLINK, s.skType, s.protocol.Protocol()
}

// GetPortID returns the port ID of the NETLINK socket.
func (s *Socket) GetPortID() int32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.portID
}
