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

package ctx

// Optional interfaces of a hook's Context that helpers and the interpreter
// type-assert. A hook implements those its program types need; the helper
// bodies in pkg/ebpf/helpers say what a missing one means.

// SockContext gives load access to the context's socket (bpf_sock fields
// behind __sk_buff.sk, bpf_sock_addr.sk, bpf_sockopt.sk, and the fields of a
// CGROUP_SOCK context itself, which is the socket). f is a Sock* id.
type SockContext interface {
	LoadSock(f FieldID) uint64
}

// SocketInfo is what get_socket_cookie and get_socket_uid need.
type SocketInfo interface {
	// SocketCookie is __sock_gen_cookie of the context's socket: a unique
	// id generated on first use. 0 if the context has no socket (skb->sk
	// NULL).
	SocketCookie() uint64

	// SocketUID is from_kuid_munged(sock_net(sk)->user_ns, sock_net_uid()),
	// and false if there is no full socket (the helper then returns
	// overflowuid).
	SocketUID() (uid uint32, ok bool)
}

// OverflowUID is the default of /proc/sys/kernel/overflowuid.
const OverflowUID = 65534

// TaskInfo gives the running task's ids in the initial namespaces, for
// get_current_pid_tgid and get_current_uid_gid. ok is false when there is no
// current task (Linux returns -EINVAL then).
type TaskInfo interface {
	CurrentTask() (tgid, pid, uid, gid uint32, ok bool)
}

// Clock gives the monotonic and boot-time clocks in nanoseconds
// (ktime_get_ns, ktime_get_boot_ns).
type Clock interface {
	MonotonicNS() uint64
	BootNS() uint64
}

// SkbHeaders gives bpf_skb_load_bytes_relative the packet from a header to
// the end of the linear data (skb_tail_pointer). ok is false when the header
// is not set (skb_mac_header_was_set, bpf_skb_has_network_header).
type SkbHeaders interface {
	MACHeader() (b []byte, ok bool)
	NetworkHeader() (b []byte, ok bool)
}
