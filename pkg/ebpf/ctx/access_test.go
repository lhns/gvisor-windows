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

import (
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

const (
	sf  = linux.BPF_PROG_TYPE_SOCKET_FILTER
	tc  = linux.BPF_PROG_TYPE_SCHED_CLS
	act = linux.BPF_PROG_TYPE_SCHED_ACT
	cgs = linux.BPF_PROG_TYPE_CGROUP_SKB
	xdp = linux.BPF_PROG_TYPE_XDP
	cgk = linux.BPF_PROG_TYPE_CGROUP_SOCK
	cga = linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR
	cso = linux.BPF_PROG_TYPE_CGROUP_SOCKOPT
	kpr = linux.BPF_PROG_TYPE_KPROBE
	trp = linux.BPF_PROG_TYPE_TRACEPOINT
)

const (
	R = false
	W = true
)

type accessCase struct {
	why    string
	t      linux.BPFProgramType
	attach linux.BPFAttachType
	off    int32
	size   uint32
	write  bool
	ok     bool
}

// Cases from the ported selftests (verifier/ctx_skb.c, verifier/wide_access.c,
// progs/verifier_cgroup_skb.c, verifier_ctx.c, verifier_xdp.c) and from the
// *_is_valid_access switches. Offsets are those of the uapi structs.
var accessCases = []accessCase{
	// __sk_buff, ctx_skb.c.
	{"access skb fields bad1", sf, 0, -4, 4, R, false},
	{"len", sf, 0, 0, 4, R, true},
	{"len dw", sf, 0, 0, 8, R, false},
	{"len write", sf, 0, 0, 4, W, false},
	{"family from sockets", sf, 0, 88, 4, R, false},
	{"remote_ip4 from sockets", sf, 0, 92, 4, R, false},
	{"local_ip4 from sockets", sf, 0, 96, 4, R, false},
	{"remote_ip6 from sockets", sf, 0, 100, 4, R, false},
	{"local_ip6 from sockets", sf, 0, 116, 4, R, false},
	{"remote_port from sockets", sf, 0, 132, 4, R, false},
	{"local_port from sockets", sf, 0, 136, 4, R, false},
	{"family from tc", tc, 0, 88, 4, R, false},
	{"family from cgroup skb", cgs, 0, 88, 4, R, true},
	{"local_ip4 from cgroup skb", cgs, 0, 96, 4, R, true},
	{"local_ip6[3] from cgroup skb", cgs, 0, 128, 4, R, true},
	{"remote_ip6[2] from cgroup skb", cgs, 0, 108, 4, R, true},
	{"remote_ip6 narrow", cgs, 0, 100, 2, R, false},
	{"remote_port from cgroup skb", cgs, 0, 132, 4, R, true},
	{"local_port from cgroup skb", cgs, 0, 136, 4, R, true},
	{"remote_ip6 write", cgs, 0, 100, 4, W, false},
	{"tc_classid from cgroup skb", cgs, 0, 72, 4, R, false},
	{"tc_classid from sockets", sf, 0, 72, 4, R, false},
	{"tc_classid from tc", tc, 0, 72, 4, R, true},
	{"data_meta from cgroup skb", cgs, 0, 140, 4, R, false},
	{"flow_keys from cgroup skb", cgs, 0, 144, 8, R, false},
	{"flow_keys from tc", tc, 0, 144, 8, R, false},
	{"napi_id write from cgroup skb", cgs, 0, 84, 4, W, false},
	{"napi_id read from cgroup skb", cgs, 0, 84, 4, R, true},
	{"data from cgroup skb (privileged)", cgs, 0, 76, 4, R, true},
	{"data_end from cgroup skb (privileged)", cgs, 0, 80, 4, R, true},
	{"data from sockets", sf, 0, 76, 4, R, false},
	{"data_end from sockets", sf, 0, 80, 4, R, false},
	{"data half load", tc, 0, 76, 2, R, false},
	{"data_end byte load", cgs, 0, 80, 1, R, false},
	{"data from tc", tc, 0, 76, 4, R, true},
	{"data_meta from tc", tc, 0, 140, 4, R, true},
	{"data_end from tc", act, 0, 80, 4, R, true},
	{"data write from tc", tc, 0, 76, 4, W, false},
	{"tstamp write from cgroup skb", cgs, 0, 152, 8, W, true},
	{"tstamp read from cgroup skb", cgs, 0, 152, 8, R, true},
	{"tstamp word", cgs, 0, 152, 4, R, false},
	{"tstamp from sockets", sf, 0, 152, 8, R, false},
	{"tstamp write from tc", tc, 0, 152, 8, W, true},
	{"mark write from sockets", sf, 0, 8, 4, W, false},
	{"tc_index write from sockets", sf, 0, 44, 4, W, false},
	{"mark write from tc", tc, 0, 8, 4, W, true},
	{"tc_index write from tc", tc, 0, 44, 4, W, true},
	{"priority write from tc", tc, 0, 32, 4, W, true},
	{"tc_classid write from tc", tc, 0, 72, 4, W, true},
	{"queue_mapping write from tc", tc, 0, 12, 4, W, true},
	{"mark write from cgroup skb", cgs, 0, 8, 4, W, true},
	{"priority write from cgroup skb", cgs, 0, 32, 4, W, true},
	{"queue_mapping write from cgroup skb", cgs, 0, 12, 4, W, false},
	{"tc_index write from cgroup skb", cgs, 0, 44, 4, W, false},
	{"protocol write from tc", tc, 0, 16, 4, W, false},
	{"mark byte write from tc", tc, 0, 8, 1, W, false},
	{"tc_index byte store", tc, 0, 47, 1, W, false},
	{"tc_index half store", tc, 0, 46, 2, W, false},
	{"hash byte store", tc, 0, 68, 1, W, false},
	{"hash half store", tc, 0, 68, 2, W, false},
	{"hash byte load 0", sf, 0, 68, 1, R, true},
	{"hash byte load 1", sf, 0, 69, 1, R, true},
	{"hash byte load 2", sf, 0, 70, 1, R, true},
	{"hash byte load 3", sf, 0, 71, 1, R, true},
	{"hash half load", sf, 0, 68, 2, R, true},
	{"hash half load 2", sf, 0, 70, 2, R, true},
	{"hash half load unaligned 1", sf, 0, 69, 2, R, false},
	{"hash half load unaligned 3", sf, 0, 71, 2, R, false},
	{"ifindex dw load", sf, 0, 40, 8, R, false},
	{"ifindex dw store", sf, 0, 40, 8, W, false},
	{"cb byte write", sf, 0, 48, 1, W, true},
	{"cb byte write last", sf, 0, 67, 1, W, true},
	{"cb half write", sf, 0, 50, 2, W, true},
	{"cb half write unaligned", sf, 0, 49, 2, W, false},
	{"cb word write", sf, 0, 52, 4, W, true},
	{"cb word write unaligned 1", sf, 0, 49, 4, W, false},
	{"cb word write unaligned 2", sf, 0, 50, 4, W, false},
	{"cb word write unaligned 3", sf, 0, 51, 4, W, false},
	{"cb word write unaligned 4", sf, 0, 54, 4, W, false},
	{"cb double write cb[0]", sf, 0, 48, 8, W, true},
	{"cb double write cb[2]", sf, 0, 56, 8, W, true},
	{"cb double read cb[2]", sf, 0, 56, 8, R, true},
	{"cb double unaligned cb[1]", sf, 0, 52, 8, W, false},
	{"cb double unaligned cb[3]", sf, 0, 60, 8, W, false},
	{"cb double oob 1", sf, 0, 64, 8, W, false},
	{"cb double oob 2", sf, 0, 64, 8, R, false},
	{"cb[4] word", sf, 0, 64, 4, W, true},
	{"cb out of range", act, 0, 48 + 256, 4, R, false},
	{"cb from tc", tc, 0, 60, 4, W, true},
	{"cb from cgroup skb", cgs, 0, 60, 8, R, false},
	{"gso_segs from cgroup skb", cgs, 0, 164, 4, R, true},
	{"gso_segs write from cgroup skb", cgs, 0, 164, 4, W, false},
	{"gso_segs from tc", tc, 0, 164, 4, R, true},
	{"gso_size from cgroup skb", cgs, 0, 176, 4, R, true},
	{"gso_size write from cgroup skb", cgs, 0, 176, 4, W, false},
	{"gso_size from tc", tc, 0, 176, 4, R, true},
	{"padding after gso_size", tc, 0, 180, 4, R, false},
	{"padding byte 181", tc, 0, 181, 1, R, false},
	{"padding byte 183", cgs, 0, 183, 1, R, false},
	{"tstamp_type byte from tc", tc, 0, 180, 1, R, true},
	{"tstamp_type word from tc", tc, 0, 180, 4, R, false},
	{"tstamp_type write from tc", tc, 0, 180, 1, W, false},
	{"tstamp_type from cgroup skb", cgs, 0, 180, 1, R, false},
	{"tstamp_type from sockets", sf, 0, 180, 1, R, false},
	{"hwtstamp from cgroup skb", cgs, 0, 184, 8, R, true},
	{"hwtstamp write from cgroup skb", cgs, 0, 184, 8, W, false},
	{"hwtstamp from tc", tc, 0, 184, 8, R, true},
	{"hwtstamp from sockets", sf, 0, 184, 8, R, false},
	{"hwtstamp word", tc, 0, 184, 4, R, false},
	{"wire_len from sockets", sf, 0, 160, 4, R, false},
	{"wire_len from tc", tc, 0, 160, 4, R, true},
	{"wire_len write from tc", tc, 0, 160, 4, W, false},
	{"wire_len from cgroup skb", cgs, 0, 160, 4, R, false},
	{"sk from sockets", sf, 0, 168, 8, R, true},
	{"sk word", sf, 0, 168, 4, R, false},
	{"sk write", tc, 0, 168, 8, W, false},
	{"end of ctx", sf, 0, 192, 4, R, false},
	{"hwtstamp end", tc, 0, 188, 4, R, false},

	// xdp_md, verifier_xdp.c.
	{"xdp ingress_ifindex", xdp, 0, 12, 4, R, true},
	{"xdp data", xdp, 0, 0, 4, R, true},
	{"xdp data_end", xdp, 0, 4, 4, R, true},
	{"xdp data_meta", xdp, 0, 8, 4, R, true},
	{"xdp rx_queue_index", xdp, 0, 16, 4, R, true},
	{"xdp rx_queue_index write", xdp, 0, 16, 4, W, false},
	{"xdp egress_ifindex", xdp, linux.BPF_XDP, 20, 4, R, false},
	{"xdp egress_ifindex devmap", xdp, linux.BPF_XDP_DEVMAP, 20, 4, R, true},
	{"xdp half", xdp, 0, 12, 2, R, false},
	{"xdp dw", xdp, 0, 0, 8, R, false},
	{"xdp unaligned", xdp, 0, 2, 4, R, false},
	{"xdp end", xdp, 0, 24, 4, R, false},
	{"xdp negative", xdp, 0, -4, 4, R, false},

	// bpf_sock_addr, wide_access.c (UDP6_SENDMSG).
	{"wide store user_ip6[0]", cga, linux.BPF_CGROUP_UDP6_SENDMSG, 8, 8, W, true},
	{"wide store user_ip6[1]", cga, linux.BPF_CGROUP_UDP6_SENDMSG, 12, 8, W, false},
	{"wide store user_ip6[2]", cga, linux.BPF_CGROUP_UDP6_SENDMSG, 16, 8, W, true},
	{"wide store user_ip6[3]", cga, linux.BPF_CGROUP_UDP6_SENDMSG, 20, 8, W, false},
	{"wide store msg_src_ip6[0]", cga, linux.BPF_CGROUP_UDP6_SENDMSG, 44, 8, W, false},
	{"wide store msg_src_ip6[1]", cga, linux.BPF_CGROUP_UDP6_SENDMSG, 48, 8, W, true},
	{"wide store msg_src_ip6[2]", cga, linux.BPF_CGROUP_UDP6_SENDMSG, 52, 8, W, false},
	{"wide store msg_src_ip6[3]", cga, linux.BPF_CGROUP_UDP6_SENDMSG, 56, 8, W, false},
	{"wide load user_ip6[0]", cga, linux.BPF_CGROUP_UDP6_SENDMSG, 8, 8, R, true},
	{"wide load user_ip6[1]", cga, linux.BPF_CGROUP_UDP6_SENDMSG, 12, 8, R, false},
	{"wide load msg_src_ip6[1]", cga, linux.BPF_CGROUP_UDP6_SENDMSG, 48, 8, R, true},
	{"wide load msg_src_ip6[3]", cga, linux.BPF_CGROUP_UDP6_SENDMSG, 56, 8, R, false},
	{"wide load user_ip6 on connect4", cga, linux.BPF_CGROUP_INET4_CONNECT, 8, 8, R, false},
	{"user_ip4 on udp6 sendmsg", cga, linux.BPF_CGROUP_UDP6_SENDMSG, 4, 4, R, false},
	{"user_ip4 on connect4", cga, linux.BPF_CGROUP_INET4_CONNECT, 4, 4, R, true},
	{"user_ip4 byte on bind4", cga, linux.BPF_CGROUP_INET4_BIND, 5, 1, R, true},
	{"user_ip4 half on bind4", cga, linux.BPF_CGROUP_INET4_BIND, 6, 2, R, true},
	{"user_ip4 write on bind4", cga, linux.BPF_CGROUP_INET4_BIND, 4, 4, W, true},
	{"user_ip4 byte write on bind4", cga, linux.BPF_CGROUP_INET4_BIND, 4, 1, W, false},
	{"user_ip4 dw on bind4", cga, linux.BPF_CGROUP_INET4_BIND, 4, 8, R, false},
	{"user_ip6 on bind4", cga, linux.BPF_CGROUP_INET4_BIND, 8, 4, R, false},
	{"user_ip6 on getsockname6", cga, linux.BPF_CGROUP_INET6_GETSOCKNAME, 20, 4, R, true},
	{"msg_src_ip4 on udp4 sendmsg", cga, linux.BPF_CGROUP_UDP4_SENDMSG, 40, 4, W, true},
	{"msg_src_ip4 on connect4", cga, linux.BPF_CGROUP_INET4_CONNECT, 40, 4, R, false},
	{"msg_src_ip6 on udp4 sendmsg", cga, linux.BPF_CGROUP_UDP4_SENDMSG, 48, 4, R, false},
	{"msg_src_ip6 on udp6 sendmsg", cga, linux.BPF_CGROUP_UDP6_SENDMSG, 56, 4, R, true},
	{"user_port", cga, linux.BPF_CGROUP_INET4_BIND, 24, 4, W, true},
	{"user_port half read", cga, linux.BPF_CGROUP_INET4_BIND, 26, 2, R, true},
	{"user_port half write", cga, linux.BPF_CGROUP_INET4_BIND, 24, 2, W, false},
	{"user_port dw", cga, linux.BPF_CGROUP_INET4_BIND, 24, 8, R, false},
	{"user_family", cga, linux.BPF_CGROUP_INET4_BIND, 0, 4, R, true},
	{"user_family write", cga, linux.BPF_CGROUP_INET4_BIND, 0, 4, W, false},
	{"user_family byte", cga, linux.BPF_CGROUP_INET4_BIND, 0, 1, R, false},
	{"family", cga, linux.BPF_CGROUP_INET4_BIND, 28, 4, R, true},
	{"type", cga, linux.BPF_CGROUP_INET4_BIND, 32, 4, R, true},
	{"protocol write", cga, linux.BPF_CGROUP_INET4_BIND, 36, 4, W, false},
	{"sk", cga, linux.BPF_CGROUP_INET4_BIND, 64, 8, R, true},
	{"sk word", cga, linux.BPF_CGROUP_INET4_BIND, 64, 4, R, false},
	{"sk write", cga, linux.BPF_CGROUP_INET4_BIND, 64, 8, W, false},
	{"sock_addr end", cga, linux.BPF_CGROUP_INET4_BIND, 72, 4, R, false},

	// bpf_sock as the CGROUP_SOCK context; the cb accesses of ctx_skb.c
	// ("wrong type") must fail.
	{"cb byte write on sock", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 48, 1, W, false},
	{"cb half write on sock", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 48, 2, W, false},
	{"cb double write on sock", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 48, 8, W, false},
	{"bound_dev_if create", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 0, 4, W, true},
	{"bound_dev_if read create", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 0, 4, R, true},
	{"bound_dev_if release", cgk, linux.BPF_CGROUP_INET_SOCK_RELEASE, 0, 4, R, true},
	{"bound_dev_if post_bind4", cgk, linux.BPF_CGROUP_INET4_POST_BIND, 0, 4, R, false},
	{"bound_dev_if byte", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 0, 1, R, false},
	{"mark create", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 16, 4, W, true},
	{"mark post_bind6", cgk, linux.BPF_CGROUP_INET6_POST_BIND, 16, 4, W, false},
	{"priority create", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 20, 4, W, true},
	{"family", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 4, 4, R, true},
	{"family byte", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 4, 1, R, true},
	{"family byte +1", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 5, 1, R, false},
	{"family write", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 4, 4, W, false},
	{"type", cgk, linux.BPF_CGROUP_INET4_POST_BIND, 8, 4, R, true},
	{"protocol half", cgk, linux.BPF_CGROUP_INET4_POST_BIND, 12, 2, R, true},
	{"src_ip4 post_bind4", cgk, linux.BPF_CGROUP_INET4_POST_BIND, 24, 4, R, true},
	{"src_ip4 byte post_bind4", cgk, linux.BPF_CGROUP_INET4_POST_BIND, 27, 1, R, true},
	{"src_ip4 post_bind4 write", cgk, linux.BPF_CGROUP_INET4_POST_BIND, 24, 4, W, false},
	{"src_ip4 create", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 24, 4, R, false},
	{"src_ip4 post_bind6", cgk, linux.BPF_CGROUP_INET6_POST_BIND, 24, 4, R, false},
	{"src_ip6 post_bind6", cgk, linux.BPF_CGROUP_INET6_POST_BIND, 40, 4, R, true},
	{"src_ip6 post_bind4", cgk, linux.BPF_CGROUP_INET4_POST_BIND, 28, 4, R, false},
	{"src_ip6 dw", cgk, linux.BPF_CGROUP_INET6_POST_BIND, 32, 8, R, false},
	{"src_port post_bind4", cgk, linux.BPF_CGROUP_INET4_POST_BIND, 44, 4, R, true},
	{"src_port post_bind6", cgk, linux.BPF_CGROUP_INET6_POST_BIND, 44, 2, R, true},
	{"src_port create", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 44, 4, R, false},
	{"dst_port half", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 48, 2, R, true},
	{"dst_port word", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 48, 4, R, true},
	{"dst_port byte 1", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 49, 1, R, true},
	{"dst_port half 49", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 49, 2, R, false},
	{"dst_port dw", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 48, 8, R, false},
	{"dst_port padding", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 50, 2, R, false},
	{"dst_port padding byte", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 51, 1, R, false},
	{"dst_ip4 byte", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 53, 1, R, true},
	{"dst_ip6[1]", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 60, 4, R, true},
	{"state", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 72, 4, R, true},
	{"rx_queue_mapping", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 76, 4, R, true},
	{"sock end", cgk, linux.BPF_CGROUP_INET_SOCK_CREATE, 80, 4, R, false},

	// bpf_sockopt.
	{"retval read getsockopt", cso, linux.BPF_CGROUP_GETSOCKOPT, 36, 4, R, true},
	{"retval read setsockopt", cso, linux.BPF_CGROUP_SETSOCKOPT, 36, 4, R, false},
	{"retval write getsockopt", cso, linux.BPF_CGROUP_GETSOCKOPT, 36, 4, W, true},
	{"retval write setsockopt", cso, linux.BPF_CGROUP_SETSOCKOPT, 36, 4, W, false},
	{"level write setsockopt", cso, linux.BPF_CGROUP_SETSOCKOPT, 24, 4, W, true},
	{"level write getsockopt", cso, linux.BPF_CGROUP_GETSOCKOPT, 24, 4, W, false},
	{"optname write setsockopt", cso, linux.BPF_CGROUP_SETSOCKOPT, 28, 4, W, true},
	{"optname write getsockopt", cso, linux.BPF_CGROUP_GETSOCKOPT, 28, 4, W, false},
	{"optname read", cso, linux.BPF_CGROUP_GETSOCKOPT, 28, 4, R, true},
	{"optlen write", cso, linux.BPF_CGROUP_GETSOCKOPT, 32, 4, W, true},
	{"optlen write setsockopt", cso, linux.BPF_CGROUP_SETSOCKOPT, 32, 4, W, true},
	{"optlen dw", cso, linux.BPF_CGROUP_GETSOCKOPT, 32, 8, R, false},
	{"optlen half", cso, linux.BPF_CGROUP_GETSOCKOPT, 32, 2, R, false},
	{"sk", cso, linux.BPF_CGROUP_GETSOCKOPT, 0, 8, R, true},
	{"sk word", cso, linux.BPF_CGROUP_GETSOCKOPT, 0, 4, R, false},
	{"sk write", cso, linux.BPF_CGROUP_GETSOCKOPT, 0, 8, W, false},
	{"optval", cso, linux.BPF_CGROUP_SETSOCKOPT, 8, 8, R, true},
	{"optval word", cso, linux.BPF_CGROUP_SETSOCKOPT, 8, 4, R, false},
	{"optval write", cso, linux.BPF_CGROUP_SETSOCKOPT, 8, 8, W, false},
	{"optval_end", cso, linux.BPF_CGROUP_SETSOCKOPT, 16, 8, R, true},
	{"sockopt end", cso, linux.BPF_CGROUP_SETSOCKOPT, 40, 4, R, false},

	// pt_regs (amd64 table) and tracepoint records.
	{"pt_regs first", kpr, 0, 0, 8, R, true},
	{"pt_regs last word", kpr, 0, 160, 8, R, true},
	{"pt_regs 4-byte tail", kpr, 0, 164, 4, R, true},
	{"pt_regs misaligned dw", kpr, 0, 164, 8, R, false},
	{"pt_regs end", kpr, 0, 168, 8, R, false},
	{"census uprobe off 248", kpr, 0, 248, 8, R, false},
	{"pt_regs write (v7.0)", kpr, 0, 80, 8, W, true},
	{"pt_regs negative", kpr, 0, -8, 8, R, false},
	{"tp common entry", trp, 0, 0, 8, R, false},
	{"tp below 8", trp, 0, 4, 4, R, false},
	{"tp first", trp, 0, 8, 8, R, true},
	{"tp last", trp, 0, 8184, 8, R, true},
	{"tp past end", trp, 0, 8192, 4, R, false},
	{"tp straddling end is not checked by Linux", trp, 0, 8188, 4, R, true},
	{"tp misaligned", trp, 0, 12, 8, R, false},
	{"tp write", trp, 0, 8, 8, W, false},
}

func TestAccessCases(t *testing.T) {
	for _, c := range accessCases {
		var tab *Table
		if c.t == kpr {
			tab = KprobeTable("amd64")
		} else {
			tab = Lookup(c.t)
		}
		if tab == nil {
			t.Errorf("%s: no table for type %d", c.why, c.t)
			continue
		}
		_, _, reason, ok := tab.ValidAccess(c.off, c.size, c.write, c.attach)
		if ok != c.ok {
			t.Errorf("%s: type %d attach %d off=%d size=%d write=%v: ok=%v, want %v", c.why, c.t, c.attach, c.off, c.size, c.write, ok, c.ok)
		}
		if !ok && reason != fmt.Sprintf("invalid bpf_context access off=%d size=%d", c.off, c.size) {
			t.Errorf("%s: reason %q", c.why, reason)
		}
	}
}

func TestKprobeARM64(t *testing.T) {
	tab := KprobeTable("arm64")
	for _, c := range []struct {
		off  int32
		size uint32
		ok   bool
	}{{248, 8, true}, {328, 8, true}, {336, 8, false}, {332, 8, false}, {332, 4, true}} {
		if _, _, _, ok := tab.ValidAccess(c.off, c.size, false, 0); ok != c.ok {
			t.Errorf("arm64 off=%d size=%d: ok=%v", c.off, c.size, ok)
		}
	}
}

// TestSweep runs every offset and size of every table: whatever is valid has
// a field that covers it, with consistent flags and shift ("no field is left
// without an accessor"), and Lookup knows exactly the ten types.
func TestSweep(t *testing.T) {
	attaches := []linux.BPFAttachType{
		linux.BPF_CGROUP_INET_INGRESS, linux.BPF_CGROUP_INET_SOCK_CREATE, linux.BPF_CGROUP_INET_SOCK_RELEASE,
		linux.BPF_CGROUP_INET4_POST_BIND, linux.BPF_CGROUP_INET6_POST_BIND,
		linux.BPF_CGROUP_INET4_BIND, linux.BPF_CGROUP_INET6_BIND, linux.BPF_CGROUP_INET4_CONNECT,
		linux.BPF_CGROUP_INET6_CONNECT, linux.BPF_CGROUP_UDP4_SENDMSG, linux.BPF_CGROUP_UDP6_SENDMSG,
		linux.BPF_CGROUP_UDP4_RECVMSG, linux.BPF_CGROUP_UDP6_RECVMSG, linux.BPF_CGROUP_INET4_GETPEERNAME,
		linux.BPF_CGROUP_INET6_GETSOCKNAME, linux.BPF_CGROUP_GETSOCKOPT, linux.BPF_CGROUP_SETSOCKOPT,
		linux.BPF_XDP, linux.BPF_XDP_DEVMAP,
	}
	types := []linux.BPFProgramType{sf, tc, act, cgs, xdp, cgk, cga, cso, kpr, trp}
	for _, typ := range types {
		tab := Lookup(typ)
		if tab == nil || tab.Type != typ {
			t.Fatalf("Lookup(%d) = %v", typ, tab)
		}
		raw := typ == kpr || typ == trp
		accepted := 0
		for _, a := range attaches {
			for off := int32(-8); off < int32(tab.Size)+16; off++ {
				if raw && off > 400 && off < int32(tab.Size)-400 {
					continue
				}
				for _, size := range []uint32{1, 2, 4, 8} {
					for _, write := range []bool{false, true} {
						f, shift, _, ok := tab.ValidAccess(off, size, write, a)
						if !ok {
							continue
						}
						accepted++
						if off < 0 || uint32(off)+size > tab.Size && typ != trp {
							t.Fatalf("type %d: accepted off=%d size=%d beyond the context", typ, off, size)
						}
						if raw {
							if f != nil {
								t.Errorf("type %d: raw context returned a field", typ)
							}
							continue
						}
						if f == nil || f.ID == 0 {
							t.Errorf("type %d attach %d off=%d size=%d write=%v: accepted without a field", typ, a, off, size, write)
							continue
						}
						o := uint32(off)
						if o < f.Off || o-f.Off != uint32(shift) && !(f.Size == 2 && size == 4) {
							t.Errorf("type %d off=%d size=%d: field %s at %d, shift %d", typ, off, size, f.Name, f.Off, shift)
						}
						if size > f.Size && !(f.Name == "dst_port" && size == 4) && !f.Wide {
							t.Errorf("type %d off=%d size=%d: field %s is only %d bytes", typ, off, size, f.Name, f.Size)
						}
						if size < f.Size && !write && !f.NarrowRead && !(f.Name == "tstamp_type") {
							t.Errorf("type %d off=%d size=%d: narrow read of %s, which has no NarrowRead", typ, off, size, f.Name)
						}
						if write && !f.Write {
							t.Errorf("type %d off=%d size=%d: write to read-only field %s", typ, off, size, f.Name)
						}
						if !write && !f.Read {
							t.Errorf("type %d off=%d size=%d: read of write-only field %s", typ, off, size, f.Name)
						}
					}
				}
			}
		}
		if accepted == 0 {
			t.Errorf("type %d accepts nothing", typ)
		}
	}
	for _, typ := range []linux.BPFProgramType{linux.BPF_PROG_TYPE_UNSPEC, linux.BPF_PROG_TYPE_PERF_EVENT, linux.BPF_PROG_TYPE_SK_SKB, linux.BPF_PROG_TYPE_CGROUP_DEVICE} {
		if Lookup(typ) != nil {
			t.Errorf("Lookup(%d) is not nil", typ)
		}
	}
}

// Every field has a unique non-zero id per table.
func TestFieldIDs(t *testing.T) {
	for _, typ := range []linux.BPFProgramType{sf, tc, act, cgs, xdp, cgk, cga, cso} {
		seen := map[FieldID]string{}
		for _, f := range Lookup(typ).Fields {
			if f.ID == 0 {
				t.Errorf("type %d: field %s has no id", typ, f.Name)
			}
			if prev, dup := seen[f.ID]; dup {
				t.Errorf("type %d: fields %s and %s share id %d", typ, prev, f.Name, f.ID)
			}
			seen[f.ID] = f.Name
		}
	}
}

func TestSockAccess(t *testing.T) {
	for _, c := range []struct {
		why    string
		common bool
		off    int32
		size   uint32
		ok     bool
	}{
		{"family (common)", true, 4, 4, true},
		{"bound_dev_if (common)", true, 0, 4, true},
		{"type (common)", true, 8, 4, false},
		{"mark (common)", true, 16, 4, false},
		{"priority (common)", true, 20, 4, false},
		{"src_ip4 (common)", true, 24, 4, true},
		{"type (full)", false, 8, 4, true},
		{"mark (full)", false, 16, 4, true},
		{"protocol byte (full)", false, 12, 1, true},
		{"dst_port byte 49", false, 49, 1, true},
		{"dst_port padding", false, 50, 2, false},
		{"state", false, 72, 4, true},
		{"negative", false, -4, 4, false},
		{"end", false, 80, 4, false},
	} {
		f, _, _, ok := SockAccess(c.common, c.off, c.size)
		if ok != c.ok || ok && f == nil {
			t.Errorf("%s: ok=%v field=%v", c.why, ok, f)
		}
	}
}

func TestPointerResults(t *testing.T) {
	check := func(typ linux.BPFProgramType, off int32, size uint32, attach linux.BPFAttachType, want Kind, null bool) {
		t.Helper()
		f, _, _, ok := Lookup(typ).ValidAccess(off, size, false, attach)
		if !ok || f.Result != want || f.MaybeNull != null {
			t.Errorf("type %d off %d: ok=%v field=%+v, want kind %d null %v", typ, off, ok, f, want, null)
		}
	}
	check(tc, 76, 4, 0, Packet, false)
	check(tc, 80, 4, 0, PacketEnd, false)
	check(tc, 140, 4, 0, PacketMeta, false)
	check(sf, 168, 8, 0, SockCommon, true)
	check(cga, 64, 8, linux.BPF_CGROUP_INET4_BIND, Socket, false)
	check(cso, 0, 8, linux.BPF_CGROUP_GETSOCKOPT, Socket, false)
	check(cso, 8, 8, linux.BPF_CGROUP_GETSOCKOPT, Packet, false)
	check(cso, 16, 8, linux.BPF_CGROUP_GETSOCKOPT, PacketEnd, false)
	check(xdp, 8, 4, 0, PacketMeta, false)
}
