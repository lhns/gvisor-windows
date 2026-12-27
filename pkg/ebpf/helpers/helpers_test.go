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

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/linux/errno"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/internal/testonly"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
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

var allTypes = []linux.BPFProgramType{sf, tc, act, cgs, xdp, cgk, cga, cso, kpr, trp}

// baseNames is bpf_base_func_proto for the census ids, with the raw variant
// of get_smp_processor_id.
var baseNames = map[int32]string{
	1:   "bpf_map_lookup_elem_proto",
	2:   "bpf_map_update_elem_proto",
	3:   "bpf_map_delete_elem_proto",
	5:   "bpf_ktime_get_ns_proto",
	8:   "bpf_get_raw_smp_processor_id_proto",
	14:  "bpf_get_current_pid_tgid_proto",
	15:  "bpf_get_current_uid_gid_proto",
	125: "bpf_ktime_get_boot_ns_proto",
	131: "bpf_ringbuf_reserve_proto",
	132: "bpf_ringbuf_submit_proto",
}

// overrides are what each selector returns before falling back to base.
var overrides = map[linux.BPFProgramType]map[int32]string{
	sf:  {46: "bpf_get_socket_cookie_proto", 47: "bpf_get_socket_uid_proto", 68: "bpf_skb_load_bytes_relative_proto"},
	cgs: {46: "bpf_get_socket_cookie_proto", 47: "bpf_get_socket_uid_proto", 68: "bpf_skb_load_bytes_relative_proto"},
	tc: {8: "bpf_get_smp_processor_id_proto", 9: "bpf_skb_store_bytes_proto", 10: "bpf_l3_csum_replace_proto",
		11: "bpf_l4_csum_replace_proto", 23: "bpf_redirect_proto", 31: "bpf_skb_change_proto_proto",
		39: "bpf_skb_pull_data_proto", 40: "bpf_csum_update_proto", 43: "bpf_skb_change_head_proto",
		46: "bpf_get_socket_cookie_proto", 47: "bpf_get_socket_uid_proto", 50: "bpf_skb_adjust_room_proto",
		68: "bpf_skb_load_bytes_relative_proto"},
	act: {8: "bpf_get_smp_processor_id_proto", 9: "bpf_skb_store_bytes_proto", 10: "bpf_l3_csum_replace_proto",
		11: "bpf_l4_csum_replace_proto", 23: "bpf_redirect_proto", 31: "bpf_skb_change_proto_proto",
		39: "bpf_skb_pull_data_proto", 40: "bpf_csum_update_proto", 43: "bpf_skb_change_head_proto",
		46: "bpf_get_socket_cookie_proto", 47: "bpf_get_socket_uid_proto", 50: "bpf_skb_adjust_room_proto",
		68: "bpf_skb_load_bytes_relative_proto"},
	xdp: {8: "bpf_get_smp_processor_id_proto", 23: "bpf_xdp_redirect_proto"},
	cgk: {46: "bpf_get_socket_cookie_sock_proto"},
	cga: {46: "bpf_get_socket_cookie_sock_addr_proto"},
	cso: {},
	kpr: {8: "bpf_get_smp_processor_id_proto", 45: "bpf_probe_read_compat_str_proto"},
	trp: {8: "bpf_get_smp_processor_id_proto", 45: "bpf_probe_read_compat_str_proto"},
}

func TestLookupMatrix(t *testing.T) {
	for _, typ := range allTypes {
		for _, id := range CensusIDs {
			want := baseNames[id]
			if o, ok := overrides[typ][id]; ok {
				want = o
			}
			p := Lookup(id, typ, 0)
			switch {
			case want == "" && p != nil:
				t.Errorf("type %d id %d: got %s, want nil", typ, id, p.Name)
			case want != "" && p == nil:
				t.Errorf("type %d id %d: nil, want %s", typ, id, want)
			case want != "" && (p.Name != want || p.ID != id):
				t.Errorf("type %d id %d: got %s (id %d), want %s", typ, id, p.Name, p.ID, want)
			}
		}
	}
	if len(CensusIDs) != 23 {
		t.Errorf("%d census ids", len(CensusIDs))
	}
}

func TestLookupUnknown(t *testing.T) {
	for _, typ := range allTypes {
		for _, id := range []int32{0, 4, 6, 7, 12, 26, 28, 87, 113, 130, 133, 9999, -1} {
			if p := Lookup(id, typ, 0); p != nil {
				t.Errorf("type %d id %d: %s without test protos", typ, id, p.Name)
			}
		}
	}
	for _, typ := range []linux.BPFProgramType{linux.BPF_PROG_TYPE_UNSPEC, linux.BPF_PROG_TYPE_SK_SKB, linux.BPF_PROG_TYPE_PERF_EVENT} {
		if p := Lookup(1, typ, 0); p != nil {
			t.Errorf("type %d id 1: %s", typ, p.Name)
		}
	}
}

func TestProtoFields(t *testing.T) {
	changes := map[int32]bool{9: true, 10: true, 11: true, 31: true, 39: true, 43: true, 50: true}
	for _, id := range CensusIDs {
		p := Lookup(id, tc, 0)
		if p == nil {
			p = Lookup(id, kpr, 0)
		}
		if p.ChangesPktData != changes[id] {
			t.Errorf("id %d: ChangesPktData %v", id, p.ChangesPktData)
		}
		pkt := id == 1 || id == 2 || id == 3
		if p.PktAccess != pkt {
			t.Errorf("id %d: PktAccess %v", id, p.PktAccess)
		}
		if p.GPLOnly != (id == 45) {
			t.Errorf("id %d: GPLOnly %v", id, p.GPLOnly)
		}
		runs := map[int32]bool{1: true, 2: true, 3: true, 5: true, 8: true, 14: true, 15: true, 46: true, 47: true, 68: true, 125: true, 131: true, 132: true}
		if (p.Run != nil) != runs[id] {
			t.Errorf("id %d: Run set %v", id, p.Run != nil)
		}
	}
	p := Lookup(131, kpr, 0)
	if p.Ret != RetPtrToRingbufMemOrNull || p.Args[0] != ArgConstMapPtr || p.Args[1] != ArgConstAllocSizeOrZero || p.Args[2] != ArgAnything {
		t.Errorf("ringbuf_reserve: %+v", p)
	}
	p = Lookup(132, kpr, 0)
	if p.Ret != RetVoid || p.Args[0] != ArgPtrToRingbufMemRelease {
		t.Errorf("ringbuf_submit: %+v", p)
	}
	p = Lookup(2, kpr, 0)
	if p.Args != (args{ArgConstMapPtr, ArgPtrToMapKey, ArgPtrToMapValue, ArgAnything}) || p.Ret != RetInteger {
		t.Errorf("map_update_elem: %+v", p)
	}
	if p = Lookup(1, kpr, 0); p.Ret != RetPtrToMapValueOrNull {
		t.Errorf("map_lookup_elem: %+v", p)
	}
	p = Lookup(9, tc, 0)
	if p.Args != (args{ArgPtrToCtx, ArgAnything, ArgPtrToMemRdonly, ArgConstSize, ArgAnything}) {
		t.Errorf("skb_store_bytes: %+v", p)
	}
	p = Lookup(68, sf, 0)
	if p.Args != (args{ArgPtrToCtx, ArgAnything, ArgPtrToUninitMem, ArgConstSize, ArgAnything}) {
		t.Errorf("skb_load_bytes_relative: %+v", p)
	}
	p = Lookup(45, trp, 0)
	if p.Args != (args{ArgPtrToUninitMem, ArgConstSizeOrZero, ArgAnything}) {
		t.Errorf("probe_read_str: %+v", p)
	}
}

func TestTestProtos(t *testing.T) {
	avail := func(id int32, typ linux.BPFProgramType) bool { return Lookup(id, typ, 0) != nil }
	t.Run("registered", func(t *testing.T) {
		t.Cleanup(RegisterTestProtos(testonly.Token{}))
		for _, typ := range allTypes {
			for _, id := range []int32{6, 7, 113, 130, 133} {
				if !avail(id, typ) {
					t.Errorf("type %d id %d missing", typ, id)
				}
			}
			skb := typ == sf || typ == cgs || typ == tc || typ == act
			if avail(26, typ) != skb {
				t.Errorf("skb_load_bytes on %d: %v", typ, !skb)
			}
			tcx := typ == tc || typ == act || typ == xdp
			if avail(28, typ) != tcx {
				t.Errorf("csum_diff on %d: %v", typ, !tcx)
			}
		}
		if p := Lookup(28, xdp, 0); p.Args[0] != ArgPtrToMemRdonlyOrNull || !p.PktAccess {
			t.Errorf("csum_diff: %+v", p)
		}
		if p := Lookup(133, tc, 0); p.Ret != RetVoid || p.Args[0] != ArgPtrToRingbufMemRelease {
			t.Errorf("ringbuf_discard: %+v", p)
		}
		// Production ids are untouched.
		if p := Lookup(1, tc, 0); p.Name != "bpf_map_lookup_elem_proto" {
			t.Errorf("map_lookup_elem: %s", p.Name)
		}
	})
	if avail(7, tc) {
		t.Error("test protos still visible after the test")
	}
}

// ---- fake Env.

type resv struct {
	rb  maps.Ringbuf
	rec maps.RingbufRecord
}

type fakeEnv struct {
	mem      map[uint16][]byte
	maps     map[uint16]maps.Map
	reserved map[uint16]resv
	next     uint16
	cpu      int
	c        ctx.Context
}

func newEnv(c ctx.Context) *fakeEnv {
	return &fakeEnv{mem: map[uint16][]byte{}, maps: map[uint16]maps.Map{}, reserved: map[uint16]resv{}, next: 100, c: c}
}

func (e *fakeEnv) span(v Value, n int) ([]byte, bool) {
	m, ok := e.mem[v.Region]
	if !ok || v.Val > uint64(len(m)) || uint64(n) > uint64(len(m))-v.Val {
		return nil, false
	}
	return m[v.Val : v.Val+uint64(n)], true
}

func (e *fakeEnv) Read(v Value, buf []byte) bool {
	s, ok := e.span(v, len(buf))
	if ok {
		copy(buf, s)
	}
	return ok
}

func (e *fakeEnv) Write(v Value, buf []byte) bool {
	s, ok := e.span(v, len(buf))
	if ok {
		copy(s, buf)
	}
	return ok
}

func (e *fakeEnv) Map(v Value) (maps.Map, bool) { m, ok := e.maps[v.Region]; return m, ok }
func (e *fakeEnv) Ctx() ctx.Context             { return e.c }
func (e *fakeEnv) CPU() int                     { return e.cpu }

func (e *fakeEnv) Scratch(n int) []byte { return make([]byte, n) }

func (e *fakeEnv) MapValue(_ maps.Map, mem []byte) Value {
	e.next++
	e.mem[e.next] = mem
	return Value{Kind: ctx.MapValue, Region: e.next}
}

func (e *fakeEnv) Reserved(rb maps.Ringbuf, rec maps.RingbufRecord) Value {
	e.next++
	e.reserved[e.next] = resv{rb, rec}
	return Value{Kind: ctx.RingbufRecord, Region: e.next}
}

func (e *fakeEnv) Record(v Value) (maps.Ringbuf, maps.RingbufRecord, bool) {
	r, ok := e.reserved[v.Region]
	return r.rb, r.rec, ok
}

func (e *fakeEnv) Release(v Value) bool {
	if _, ok := e.reserved[v.Region]; !ok {
		return false
	}
	delete(e.reserved, v.Region)
	return true
}

// buf adds a memory region and returns a pointer to its start.
func (e *fakeEnv) buf(b []byte) Value {
	e.next++
	e.mem[e.next] = b
	return Value{Kind: ctx.Stack, Region: e.next}
}

func (e *fakeEnv) mapPtr(m maps.Map) Value {
	e.next++
	e.maps[e.next] = m
	return Value{Kind: ctx.MapPtr, Region: e.next}
}

// fakeMap is a ProgMap with a per-CPU option.
type fakeMap struct {
	maps.Map
	spec   maps.Spec
	percpu bool
	data   map[string][][]byte
	err    error
}

func newFakeMap(key, value uint32, percpu bool) *fakeMap {
	return &fakeMap{spec: maps.Spec{KeySize: key, ValueSize: value}, percpu: percpu, data: map[string][][]byte{}}
}

func (m *fakeMap) Spec() maps.Spec { return m.spec }

func (m *fakeMap) slots(key []byte) [][]byte { return m.data[string(key)] }

func (m *fakeMap) LookupProg(key []byte, cpu int) []byte {
	s := m.slots(key)
	if s == nil {
		return nil
	}
	if m.percpu {
		return s[cpu]
	}
	return s[0]
}

func (m *fakeMap) UpdateProg(key, value []byte, flags uint64, cpu int) error {
	if m.err != nil {
		return m.err
	}
	if len(value) != int(m.spec.ValueSize) {
		return linuxerr.EINVAL
	}
	s := m.slots(key)
	if s == nil {
		n := 1
		if m.percpu {
			n = 4
		}
		for i := 0; i < n; i++ {
			s = append(s, make([]byte, m.spec.ValueSize))
		}
		m.data[string(key)] = s
	}
	if m.percpu {
		copy(s[cpu], value)
	} else {
		copy(s[0], value)
	}
	return nil
}

func (m *fakeMap) DeleteProg(key []byte) error {
	if m.slots(key) == nil {
		return linuxerr.ENOENT
	}
	delete(m.data, string(key))
	return nil
}

type fakeRB struct {
	maps.Ringbuf
	limit   uint64
	pos     uint64
	commits []commit
}

type commit struct {
	rec     maps.RingbufRecord
	discard bool
	flags   uint64
}

func (r *fakeRB) Reserve(size uint64) (maps.RingbufRecord, bool) {
	if size > r.limit {
		return maps.RingbufRecord{}, false
	}
	r.pos += 8
	rec := maps.RingbufRecord{Pos: r.pos, Len: uint32(size)}
	r.pos += size
	return rec, true
}

func (r *fakeRB) Submit(rec maps.RingbufRecord, discard bool, flags uint64) {
	r.commits = append(r.commits, commit{rec, discard, flags})
}

// fakeCtx implements ctx.Context only.
type fakeCtx struct{}

func (fakeCtx) Load(ctx.FieldID) uint64        { return 0 }
func (fakeCtx) Store(ctx.FieldID, uint64) bool { return true }
func (fakeCtx) Packet() []byte                 { return nil }

// fullCtx adds every optional interface.
type fullCtx struct {
	fakeCtx
	tgid, pid, uid, gid uint32
	hasTask             bool
	cookie              uint64
	sockUID             uint32
	hasSock             bool
	mac, net            []byte
	macSet, netSet      bool
}

func (c *fullCtx) CurrentTask() (uint32, uint32, uint32, uint32, bool) {
	return c.tgid, c.pid, c.uid, c.gid, c.hasTask
}
func (c *fullCtx) SocketCookie() uint64          { return c.cookie }
func (c *fullCtx) SocketUID() (uint32, bool)     { return c.sockUID, c.hasSock }
func (c *fullCtx) MonotonicNS() uint64           { return 1111 }
func (c *fullCtx) BootNS() uint64                { return 2222 }
func (c *fullCtx) MACHeader() ([]byte, bool)     { return c.mac, c.macSet }
func (c *fullCtx) NetworkHeader() ([]byte, bool) { return c.net, c.netSet }

func neg(e errno.Errno) uint64 { return uint64(-int64(e)) }

func call(t *testing.T, p *Proto, e *fakeEnv, a ...Value) (Value, bool) {
	t.Helper()
	var args [5]Value
	copy(args[:], a)
	return p.Run(e, args)
}

func mustCall(t *testing.T, p *Proto, e *fakeEnv, a ...Value) Value {
	t.Helper()
	v, ok := call(t, p, e, a...)
	if !ok {
		t.Fatalf("%s: defect", p.Name)
	}
	return v
}

func TestMapHelpers(t *testing.T) {
	e := newEnv(fakeCtx{})
	m := newFakeMap(4, 8, false)
	mp := e.mapPtr(m)
	key := e.buf([]byte{1, 0, 0, 0})
	val := e.buf([]byte{9, 8, 7, 6, 5, 4, 3, 2})
	lookup, update, del := Lookup(1, kpr, 0), Lookup(2, kpr, 0), Lookup(3, kpr, 0)

	if v := mustCall(t, lookup, e, mp, key); v.Kind != ctx.Scalar || v.Val != 0 {
		t.Errorf("lookup of a missing key: %+v", v)
	}
	if v := mustCall(t, update, e, mp, key, val, Value{Val: 0}); v.Val != 0 {
		t.Errorf("update: %d", int64(v.Val))
	}
	v := mustCall(t, lookup, e, mp, key)
	if v.Kind != ctx.MapValue {
		t.Fatalf("lookup: %+v", v)
	}
	// The returned pointer aliases the map's memory.
	e.Write(v, []byte{0xaa})
	if m.LookupProg([]byte{1, 0, 0, 0}, 0)[0] != 0xaa {
		t.Error("lookup value is not the map's memory")
	}
	if v := mustCall(t, del, e, mp, key); v.Val != 0 {
		t.Errorf("delete: %d", int64(v.Val))
	}
	if v := mustCall(t, del, e, mp, key); v.Val != neg(linuxerr.ENOENT.Errno()) {
		t.Errorf("delete of a missing key: %d", int64(v.Val))
	}
	m.err = linuxerr.E2BIG
	if v := mustCall(t, update, e, mp, key, val, Value{}); v.Val != neg(linuxerr.E2BIG.Errno()) {
		t.Errorf("update error: %d", int64(v.Val))
	}
	// A pointer argument outside its region, or a non-map, is a defect.
	if _, ok := call(t, lookup, e, mp, Value{Region: 4242}); ok {
		t.Error("bad key pointer accepted")
	}
	if _, ok := call(t, lookup, e, key, key); ok {
		t.Error("non-map accepted as a map")
	}
}

func TestMapHelpersPerCPU(t *testing.T) {
	e := newEnv(fakeCtx{})
	m := newFakeMap(4, 4, true)
	mp := e.mapPtr(m)
	key := e.buf([]byte{7, 0, 0, 0})
	val := e.buf([]byte{1, 2, 3, 4})
	lookup, update := Lookup(1, tc, 0), Lookup(2, tc, 0)
	e.cpu = 2
	mustCall(t, update, e, mp, key, val, Value{})
	if v := mustCall(t, lookup, e, mp, key); v.Kind != ctx.MapValue {
		t.Fatalf("cpu 2: %+v", v)
	}
	if got := m.LookupProg([]byte{7, 0, 0, 0}, 2); !bytes.Equal(got, []byte{1, 2, 3, 4}) {
		t.Errorf("cpu 2 slot %v", got)
	}
	if got := m.LookupProg([]byte{7, 0, 0, 0}, 0); !bytes.Equal(got, []byte{0, 0, 0, 0}) {
		t.Errorf("cpu 0 slot %v", got)
	}
}

func TestScalarHelpers(t *testing.T) {
	c := &fullCtx{tgid: 10, pid: 11, uid: 1000, gid: 2000, hasTask: true}
	e := newEnv(c)
	e.cpu = 3
	if v := mustCall(t, Lookup(5, kpr, 0), e); v.Val != 1111 {
		t.Errorf("ktime_get_ns %d", v.Val)
	}
	if v := mustCall(t, Lookup(125, kpr, 0), e); v.Val != 2222 {
		t.Errorf("ktime_get_boot_ns %d", v.Val)
	}
	for _, typ := range []linux.BPFProgramType{kpr, tc, sf} {
		if v := mustCall(t, Lookup(8, typ, 0), e); v.Val != 3 {
			t.Errorf("get_smp_processor_id %d", v.Val)
		}
	}
	if v := mustCall(t, Lookup(14, kpr, 0), e); v.Val != 10<<32|11 {
		t.Errorf("get_current_pid_tgid %#x", v.Val)
	}
	if v := mustCall(t, Lookup(15, kpr, 0), e); v.Val != 2000<<32|1000 {
		t.Errorf("get_current_uid_gid %#x", v.Val)
	}
	c.hasTask = false
	if v := mustCall(t, Lookup(14, kpr, 0), e); v.Val != neg(linuxerr.EINVAL.Errno()) {
		t.Errorf("no task: %d", int64(v.Val))
	}
	if v := mustCall(t, Lookup(15, kpr, 0), e); v.Val != neg(linuxerr.EINVAL.Errno()) {
		t.Errorf("no task: %d", int64(v.Val))
	}
	// A hook without the interfaces is a defect for the ones that need it.
	bare := newEnv(fakeCtx{})
	for _, id := range []int32{5, 125, 14, 15} {
		if _, ok := call(t, Lookup(id, kpr, 0), bare); ok {
			t.Errorf("id %d ran without its ctx interface", id)
		}
	}
}

func TestSocketHelpers(t *testing.T) {
	c := &fullCtx{cookie: 0xfeed}
	e := newEnv(c)
	for _, p := range []*Proto{Lookup(46, sf, 0), Lookup(46, cgk, 0), Lookup(46, cga, linux.BPF_CGROUP_INET4_BIND)} {
		if v := mustCall(t, p, e); v.Val != 0xfeed {
			t.Errorf("%s: %#x", p.Name, v.Val)
		}
	}
	c.cookie = 0
	if v := mustCall(t, Lookup(46, tc, 0), e); v.Val != 0 {
		t.Errorf("cookie without a socket: %d", v.Val)
	}
	uid := Lookup(47, tc, 0)
	if v := mustCall(t, uid, e); v.Val != 65534 {
		t.Errorf("uid without a full socket: %d", v.Val)
	}
	c.hasSock, c.sockUID = true, 1234
	if v := mustCall(t, uid, e); v.Val != 1234 {
		t.Errorf("uid: %d", v.Val)
	}
	// No socket support in the context at all: no socket.
	bare := newEnv(fakeCtx{})
	if v := mustCall(t, uid, bare); v.Val != 65534 {
		t.Errorf("bare uid: %d", v.Val)
	}
	if v := mustCall(t, Lookup(46, sf, 0), bare); v.Val != 0 {
		t.Errorf("bare cookie: %d", v.Val)
	}
}

func TestSkbLoadBytesRelative(t *testing.T) {
	mac := []byte("MACMACMACMACMAC-NETNETNET")
	c := &fullCtx{mac: mac, macSet: true, net: mac[15:], netSet: true}
	e := newEnv(c)
	p := Lookup(68, sf, 0)
	efault := neg(linuxerr.EFAULT.Errno())
	dirty := func(n int) []byte { return bytes.Repeat([]byte{0xaa}, n) }
	for _, tt := range []struct {
		why            string
		off, n, start  uint64
		want           []byte // nil: failure
		macSet, netSet bool
	}{
		{"mac", 0, 3, 0, []byte("MAC"), true, true},
		{"mac offset", 15, 4, 0, []byte("-NET"), true, true},
		{"net", 1, 5, 1, []byte("NETNE"), true, true},
		{"whole", 0, uint64(len(mac)), 0, mac, true, true},
		{"one past the tail", 0, uint64(len(mac)) + 1, 0, nil, true, true},
		{"offset past the tail", 100, 1, 0, nil, true, true},
		{"offset over 0xffff", 0x10000, 1, 0, nil, true, true},
		{"offset 0xffff", 0xffff, 1, 0, nil, true, true},
		{"bad start_header", 0, 1, 2, nil, true, true},
		{"mac header not set", 0, 1, 0, nil, false, true},
		{"network header not set", 0, 1, 1, nil, true, false},
		{"u32 truncation of the offset", 1<<32 | 15, 4, 0, []byte("-NET"), true, true},
		{"u32 truncation of start_header", 0, 3, 1 << 32, []byte("MAC"), true, true},
	} {
		c.macSet, c.netSet = tt.macSet, tt.netSet
		n := int(uint32(tt.n))
		to := e.buf(dirty(n))
		v := mustCall(t, p, e, Value{}, Value{Val: tt.off}, to, Value{Val: tt.n}, Value{Val: tt.start})
		got := e.mem[to.Region]
		if tt.want != nil {
			if v.Val != 0 || !bytes.Equal(got, tt.want) {
				t.Errorf("%s: ret %d, data %q", tt.why, int64(v.Val), got)
			}
			continue
		}
		if v.Val != efault || !bytes.Equal(got, make([]byte, n)) {
			t.Errorf("%s: ret %d, data %v (want -EFAULT and zeroes)", tt.why, int64(v.Val), got)
		}
	}
	// Lengths above one copy chunk.
	big := make([]byte, 20000)
	for i := range big {
		big[i] = byte(i)
	}
	c.mac, c.macSet = big, true
	to := e.buf(make([]byte, 10000))
	if v := mustCall(t, p, e, Value{}, Value{Val: 5000}, to, Value{Val: 10000}, Value{Val: 0}); v.Val != 0 || !bytes.Equal(e.mem[to.Region], big[5000:15000]) {
		t.Errorf("big copy: %d", int64(v.Val))
	}
	to = e.buf(dirty(10000))
	if v := mustCall(t, p, e, Value{}, Value{Val: 15000}, to, Value{Val: 10000}, Value{Val: 0}); v.Val != efault || !bytes.Equal(e.mem[to.Region], make([]byte, 10000)) {
		t.Errorf("big failing copy: %d", int64(v.Val))
	}
	// The destination is checked: too small a buffer is a defect, and a
	// hook without header access too.
	if _, ok := call(t, p, e, Value{}, Value{}, e.buf(make([]byte, 4)), Value{Val: 8}, Value{}); ok {
		t.Error("short destination accepted")
	}
	if _, ok := call(t, p, newEnv(fakeCtx{}), Value{}, Value{}, to, Value{Val: 1}, Value{}); ok {
		t.Error("context without SkbHeaders accepted")
	}
}

func TestRingbufHelpers(t *testing.T) {
	t.Cleanup(RegisterTestProtos(testonly.Token{}))
	e := newEnv(fakeCtx{})
	rb := &fakeRB{limit: 100}
	mp := e.mapPtr(rb)
	reserve, submit, discard := Lookup(131, kpr, 0), Lookup(132, kpr, 0), Lookup(133, kpr, 0)

	if v := mustCall(t, reserve, e, mp, Value{Val: 8}, Value{Val: 1}); v.Kind != ctx.Scalar || v.Val != 0 {
		t.Errorf("reserve with flags: %+v", v)
	}
	if len(e.reserved) != 0 {
		t.Error("reserve with flags reserved")
	}
	if v := mustCall(t, reserve, e, mp, Value{Val: 101}, Value{}); v.Kind != ctx.Scalar || v.Val != 0 {
		t.Errorf("reserve too big: %+v", v)
	}
	r1 := mustCall(t, reserve, e, mp, Value{Val: 16}, Value{})
	if r1.Kind != ctx.RingbufRecord {
		t.Fatalf("reserve: %+v", r1)
	}
	r2 := mustCall(t, reserve, e, mp, Value{Val: 8}, Value{})
	// Flags are not validated by submit (ringbuf.c passes them on).
	mustCall(t, submit, e, r1, Value{Val: 0xdead})
	mustCall(t, discard, e, r2, Value{Val: 1})
	if len(rb.commits) != 2 {
		t.Fatalf("commits %+v", rb.commits)
	}
	if c := rb.commits[0]; c.discard || c.flags != 0xdead || c.rec.Len != 16 {
		t.Errorf("submit: %+v", c)
	}
	if c := rb.commits[1]; !c.discard || c.flags != 1 || c.rec.Len != 8 {
		t.Errorf("discard: %+v", c)
	}
	// A record is released once; a second submit through a copy is a defect.
	if _, ok := call(t, submit, e, r1, Value{}); ok {
		t.Error("double submit accepted")
	}
	if _, ok := call(t, reserve, e, e.buf(nil), Value{Val: 8}, Value{}); ok {
		t.Error("non-map accepted by ringbuf_reserve")
	}
	if _, ok := call(t, reserve, e, e.mapPtr(newFakeMap(4, 4, false)), Value{Val: 8}, Value{}); ok {
		t.Error("hash map accepted by ringbuf_reserve")
	}
}
