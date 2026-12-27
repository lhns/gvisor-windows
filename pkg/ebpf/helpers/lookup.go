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

package helpers

import "gvisor.dev/gvisor/pkg/abi/linux"

// Helper ids (___BPF_FUNC_MAPPER).
const (
	FuncMapLookupElem        = 1
	FuncMapUpdateElem        = 2
	FuncMapDeleteElem        = 3
	FuncKtimeGetNS           = 5
	FuncTracePrintk          = 6
	FuncGetPrandomU32        = 7
	FuncGetSMPProcessorID    = 8
	FuncSkbStoreBytes        = 9
	FuncL3CsumReplace        = 10
	FuncL4CsumReplace        = 11
	FuncGetCurrentPidTgid    = 14
	FuncGetCurrentUIDGid     = 15
	FuncRedirect             = 23
	FuncSkbLoadBytes         = 26
	FuncCsumDiff             = 28
	FuncSkbChangeProto       = 31
	FuncSkbPullData          = 39
	FuncCsumUpdate           = 40
	FuncSkbChangeHead        = 43
	FuncProbeReadStr         = 45
	FuncGetSocketCookie      = 46
	FuncGetSocketUID         = 47
	FuncSkbAdjustRoom        = 50
	FuncSkbLoadBytesRelative = 68
	FuncProbeReadKernel      = 113
	FuncKtimeGetBootNS       = 125
	FuncRingbufOutput        = 130
	FuncRingbufReserve       = 131
	FuncRingbufSubmit        = 132
	FuncRingbufDiscard       = 133
)

// CensusIDs are the 23 helpers of the census.
var CensusIDs = []int32{1, 2, 3, 5, 8, 9, 10, 11, 14, 15, 23, 31, 39, 40, 43, 45, 46, 47, 50, 68, 125, 131, 132}

type args = [5]ArgType

// Prototypes, one per kernel struct bpf_func_proto (the name says which).
var (
	mapLookupElem = &Proto{ID: FuncMapLookupElem, Name: "bpf_map_lookup_elem_proto", Ret: RetPtrToMapValueOrNull,
		Args: args{ArgConstMapPtr, ArgPtrToMapKey}, PktAccess: true, Run: runMapLookup}
	mapUpdateElem = &Proto{ID: FuncMapUpdateElem, Name: "bpf_map_update_elem_proto", Ret: RetInteger,
		Args: args{ArgConstMapPtr, ArgPtrToMapKey, ArgPtrToMapValue, ArgAnything}, PktAccess: true, Run: runMapUpdate}
	mapDeleteElem = &Proto{ID: FuncMapDeleteElem, Name: "bpf_map_delete_elem_proto", Ret: RetInteger,
		Args: args{ArgConstMapPtr, ArgPtrToMapKey}, PktAccess: true, Run: runMapDelete}
	ktimeGetNS = &Proto{ID: FuncKtimeGetNS, Name: "bpf_ktime_get_ns_proto", Ret: RetInteger, Run: runKtimeGetNS}

	// get_smp_processor_id: the base proto is the raw variant; tc, XDP and
	// tracing have their own.
	rawSMPProcessorID = &Proto{ID: FuncGetSMPProcessorID, Name: "bpf_get_raw_smp_processor_id_proto", Ret: RetInteger, Run: runGetSMPProcessorID}
	smpProcessorID    = &Proto{ID: FuncGetSMPProcessorID, Name: "bpf_get_smp_processor_id_proto", Ret: RetInteger, Run: runGetSMPProcessorID}

	currentPidTgid = &Proto{ID: FuncGetCurrentPidTgid, Name: "bpf_get_current_pid_tgid_proto", Ret: RetInteger, Run: runGetCurrentPidTgid}
	currentUIDGid  = &Proto{ID: FuncGetCurrentUIDGid, Name: "bpf_get_current_uid_gid_proto", Ret: RetInteger, Run: runGetCurrentUIDGid}
	ktimeGetBootNS = &Proto{ID: FuncKtimeGetBootNS, Name: "bpf_ktime_get_boot_ns_proto", Ret: RetInteger, Run: runKtimeGetBootNS}
	ringbufReserve = &Proto{ID: FuncRingbufReserve, Name: "bpf_ringbuf_reserve_proto", Ret: RetPtrToRingbufMemOrNull,
		Args: args{ArgConstMapPtr, ArgConstAllocSizeOrZero, ArgAnything}, Run: runRingbufReserve}
	ringbufSubmit = &Proto{ID: FuncRingbufSubmit, Name: "bpf_ringbuf_submit_proto", Ret: RetVoid,
		Args: args{ArgPtrToRingbufMemRelease, ArgAnything}, Run: runRingbufSubmit}

	// tc only (Run nil: the hooks that run these do not exist).
	skbStoreBytes = &Proto{ID: FuncSkbStoreBytes, Name: "bpf_skb_store_bytes_proto", Ret: RetInteger,
		Args: args{ArgPtrToCtx, ArgAnything, ArgPtrToMemRdonly, ArgConstSize, ArgAnything}, ChangesPktData: true}
	l3CsumReplace = &Proto{ID: FuncL3CsumReplace, Name: "bpf_l3_csum_replace_proto", Ret: RetInteger,
		Args: args{ArgPtrToCtx, ArgAnything, ArgAnything, ArgAnything, ArgAnything}, ChangesPktData: true}
	l4CsumReplace = &Proto{ID: FuncL4CsumReplace, Name: "bpf_l4_csum_replace_proto", Ret: RetInteger,
		Args: args{ArgPtrToCtx, ArgAnything, ArgAnything, ArgAnything, ArgAnything}, ChangesPktData: true}
	redirect       = &Proto{ID: FuncRedirect, Name: "bpf_redirect_proto", Ret: RetInteger, Args: args{ArgAnything, ArgAnything}}
	xdpRedirect    = &Proto{ID: FuncRedirect, Name: "bpf_xdp_redirect_proto", Ret: RetInteger, Args: args{ArgAnything, ArgAnything}}
	skbChangeProto = &Proto{ID: FuncSkbChangeProto, Name: "bpf_skb_change_proto_proto", Ret: RetInteger,
		Args: args{ArgPtrToCtx, ArgAnything, ArgAnything}, ChangesPktData: true}
	skbPullData = &Proto{ID: FuncSkbPullData, Name: "bpf_skb_pull_data_proto", Ret: RetInteger,
		Args: args{ArgPtrToCtx, ArgAnything}, ChangesPktData: true}
	csumUpdate    = &Proto{ID: FuncCsumUpdate, Name: "bpf_csum_update_proto", Ret: RetInteger, Args: args{ArgPtrToCtx, ArgAnything}}
	skbChangeHead = &Proto{ID: FuncSkbChangeHead, Name: "bpf_skb_change_head_proto", Ret: RetInteger,
		Args: args{ArgPtrToCtx, ArgAnything, ArgAnything}, ChangesPktData: true}
	skbAdjustRoom = &Proto{ID: FuncSkbAdjustRoom, Name: "bpf_skb_adjust_room_proto", Ret: RetInteger,
		Args: args{ArgPtrToCtx, ArgAnything, ArgAnything, ArgAnything}, ChangesPktData: true}

	// tracing only.
	probeReadCompatStr = &Proto{ID: FuncProbeReadStr, Name: "bpf_probe_read_compat_str_proto", Ret: RetInteger, GPLOnly: true,
		Args: args{ArgPtrToUninitMem, ArgConstSizeOrZero, ArgAnything}}

	getSocketCookie         = &Proto{ID: FuncGetSocketCookie, Name: "bpf_get_socket_cookie_proto", Ret: RetInteger, Args: args{ArgPtrToCtx}, Run: runGetSocketCookie}
	getSocketCookieSock     = &Proto{ID: FuncGetSocketCookie, Name: "bpf_get_socket_cookie_sock_proto", Ret: RetInteger, Args: args{ArgPtrToCtx}, Run: runGetSocketCookie}
	getSocketCookieSockAddr = &Proto{ID: FuncGetSocketCookie, Name: "bpf_get_socket_cookie_sock_addr_proto", Ret: RetInteger, Args: args{ArgPtrToCtx}, Run: runGetSocketCookie}
	getSocketUID            = &Proto{ID: FuncGetSocketUID, Name: "bpf_get_socket_uid_proto", Ret: RetInteger, Args: args{ArgPtrToCtx}, Run: runGetSocketUID}
	skbLoadBytesRelative    = &Proto{ID: FuncSkbLoadBytesRelative, Name: "bpf_skb_load_bytes_relative_proto", Ret: RetInteger,
		Args: args{ArgPtrToCtx, ArgAnything, ArgPtrToUninitMem, ArgConstSize, ArgAnything}, Run: runSkbLoadBytesRelative}
)

// base is bpf_base_func_proto for the helpers of the census (privileged
// loaders only, so the CAP_BPF and CAP_PERFMON checks pass).
func base(id int32) *Proto {
	switch id {
	case FuncMapLookupElem:
		return mapLookupElem
	case FuncMapUpdateElem:
		return mapUpdateElem
	case FuncMapDeleteElem:
		return mapDeleteElem
	case FuncGetSMPProcessorID:
		return rawSMPProcessorID
	case FuncKtimeGetNS:
		return ktimeGetNS
	case FuncKtimeGetBootNS:
		return ktimeGetBootNS
	case FuncRingbufReserve:
		return ringbufReserve
	case FuncRingbufSubmit:
		return ringbufSubmit
	case FuncGetCurrentPidTgid:
		return currentPidTgid
	case FuncGetCurrentUIDGid:
		return currentUIDGid
	}
	return nil
}

// skFilter is sk_filter_func_proto (CGROUP_SKB reaches it through
// cg_skb_func_proto: cgroup_common_func_proto has none of the 23).
func skFilter(id int32) *Proto {
	switch id {
	case FuncSkbLoadBytesRelative:
		return skbLoadBytesRelative
	case FuncGetSocketCookie:
		return getSocketCookie
	case FuncGetSocketUID:
		return getSocketUID
	}
	return base(id)
}

// tcClsAct is tc_cls_act_func_proto.
func tcClsAct(id int32) *Proto {
	switch id {
	case FuncSkbStoreBytes:
		return skbStoreBytes
	case FuncL3CsumReplace:
		return l3CsumReplace
	case FuncL4CsumReplace:
		return l4CsumReplace
	case FuncRedirect:
		return redirect
	case FuncSkbChangeProto:
		return skbChangeProto
	case FuncSkbPullData:
		return skbPullData
	case FuncCsumUpdate:
		return csumUpdate
	case FuncSkbChangeHead:
		return skbChangeHead
	case FuncSkbAdjustRoom:
		return skbAdjustRoom
	case FuncGetSMPProcessorID:
		return smpProcessorID
	case FuncSkbLoadBytesRelative:
		return skbLoadBytesRelative
	case FuncGetSocketCookie:
		return getSocketCookie
	case FuncGetSocketUID:
		return getSocketUID
	}
	return base(id)
}

// xdpProto is xdp_func_proto.
func xdpProto(id int32) *Proto {
	switch id {
	case FuncGetSMPProcessorID:
		return smpProcessorID
	case FuncRedirect:
		return xdpRedirect
	}
	return base(id)
}

// tracing is kprobe_prog_func_proto / tp_prog_func_proto through
// bpf_tracing_func_proto (probe_read_str needs
// CONFIG_ARCH_HAS_NON_OVERLAPPING_ADDRESS_SPACE, set on x86 and arm64).
func tracing(id int32) *Proto {
	switch id {
	case FuncGetSMPProcessorID:
		return smpProcessorID
	case FuncProbeReadStr:
		return probeReadCompatStr
	}
	return base(id)
}

// Lookup is the *_func_proto selection: the prototype helper id has for a
// program of type t with expected attach type a, or nil, which the verifier
// reports as "unknown func" (EINVAL). Only the 23 census helpers exist, plus
// the test-only ones after RegisterTestProtos.
func Lookup(id int32, t linux.BPFProgramType, a linux.BPFAttachType) *Proto {
	var p *Proto
	switch t {
	case linux.BPF_PROG_TYPE_SOCKET_FILTER, linux.BPF_PROG_TYPE_CGROUP_SKB:
		p = skFilter(id)
	case linux.BPF_PROG_TYPE_SCHED_CLS, linux.BPF_PROG_TYPE_SCHED_ACT:
		p = tcClsAct(id)
	case linux.BPF_PROG_TYPE_XDP:
		p = xdpProto(id)
	case linux.BPF_PROG_TYPE_CGROUP_SOCK:
		if id == FuncGetSocketCookie {
			p = getSocketCookieSock
		} else {
			p = base(id)
		}
	case linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR:
		if id == FuncGetSocketCookie {
			p = getSocketCookieSockAddr
		} else {
			p = base(id)
		}
	case linux.BPF_PROG_TYPE_CGROUP_SOCKOPT:
		p = base(id)
	case linux.BPF_PROG_TYPE_KPROBE, linux.BPF_PROG_TYPE_TRACEPOINT:
		p = tracing(id)
	default:
		return nil
	}
	if p == nil {
		p = testProto(id, t, a)
	}
	return p
}
