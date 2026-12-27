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

// TestCensus is the census gate (ADR 0079 milestone 2): the programs that
// Android 15's loaders select from the 18 BPF objects of redroid (test/
// ebpf-census/elf), loaded as test/ebpf-census/loader.c loads them (a port of
// the part that selects programs and maps, with fake maps) at the kernel
// versions 6.6.0 and 4.19.0, must get the verdicts of the native kernel:
//
//	6.6.0: 63 selected, 61 accepted, the uprobe rejected with EACCES
//	       (off=248), fuse/media has no program type.
//	4.19.0: 42 selected, 32 accepted, 9 rejected with EBADF (their ringbuf
//	       maps need 5.8, so the loader skips the maps and the relocation
//	       is fd -1), fuse/media has no program type.
//
// Programs that the verifier does not accept yet (stage 4) are in
// testdata/census_known_failures.txt: the list only shrinks.

import (
	"bufio"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

const (
	censusLoaderVer = 46 // "BpfLoader version 0x0002e" in the image
	censusPageSize  = 4096
	censusUnspec    = linux.BPF_CGROUP_INET_INGRESS // BPF_ATTACH_TYPE_UNSPEC
	censusLogSize   = 0xfffff
)

func kv(a, b, c uint32) uint32 { return a<<24 | b<<16 | c }

// ignore_on_* bits of a def: the image's build type is userdebug, the host
// x86_64 (the native control).
const (
	ignoreUserdebug = 0x04
	ignoreX86_64    = 0x40
)

type censusSecType struct {
	prefix string
	typ    linux.BPFProgramType
	attach linux.BPFAttachType
}

// The section prefixes of netbpfload (APEX objects) and bpfloader.
var (
	censusNetTypes = []censusSecType{
		{"bind4/", linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_CGROUP_INET4_BIND},
		{"bind6/", linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_CGROUP_INET6_BIND},
		{"cgroupskb/", linux.BPF_PROG_TYPE_CGROUP_SKB, censusUnspec},
		{"cgroupsock/", linux.BPF_PROG_TYPE_CGROUP_SOCK, censusUnspec},
		{"cgroupsockcreate/", linux.BPF_PROG_TYPE_CGROUP_SOCK, linux.BPF_CGROUP_INET_SOCK_CREATE},
		{"cgroupsockrelease/", linux.BPF_PROG_TYPE_CGROUP_SOCK, linux.BPF_CGROUP_INET_SOCK_RELEASE},
		{"connect4/", linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_CGROUP_INET4_CONNECT},
		{"connect6/", linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_CGROUP_INET6_CONNECT},
		{"egress/", linux.BPF_PROG_TYPE_CGROUP_SKB, linux.BPF_CGROUP_INET_EGRESS},
		{"getsockopt/", linux.BPF_PROG_TYPE_CGROUP_SOCKOPT, linux.BPF_CGROUP_GETSOCKOPT},
		{"ingress/", linux.BPF_PROG_TYPE_CGROUP_SKB, linux.BPF_CGROUP_INET_INGRESS},
		{"lwt_in/", linux.BPF_PROG_TYPE_LWT_IN, censusUnspec},
		{"lwt_out/", linux.BPF_PROG_TYPE_LWT_OUT, censusUnspec},
		{"lwt_seg6local/", linux.BPF_PROG_TYPE_LWT_SEG6LOCAL, censusUnspec},
		{"lwt_xmit/", linux.BPF_PROG_TYPE_LWT_XMIT, censusUnspec},
		{"postbind4/", linux.BPF_PROG_TYPE_CGROUP_SOCK, linux.BPF_CGROUP_INET4_POST_BIND},
		{"postbind6/", linux.BPF_PROG_TYPE_CGROUP_SOCK, linux.BPF_CGROUP_INET6_POST_BIND},
		{"recvmsg4/", linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_CGROUP_UDP4_RECVMSG},
		{"recvmsg6/", linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_CGROUP_UDP6_RECVMSG},
		{"schedact/", linux.BPF_PROG_TYPE_SCHED_ACT, censusUnspec},
		{"schedcls/", linux.BPF_PROG_TYPE_SCHED_CLS, censusUnspec},
		{"sendmsg4/", linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_CGROUP_UDP4_SENDMSG},
		{"sendmsg6/", linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_CGROUP_UDP6_SENDMSG},
		{"setsockopt/", linux.BPF_PROG_TYPE_CGROUP_SOCKOPT, linux.BPF_CGROUP_SETSOCKOPT},
		{"skfilter/", linux.BPF_PROG_TYPE_SOCKET_FILTER, censusUnspec},
		{"sockops/", linux.BPF_PROG_TYPE_SOCK_OPS, linux.BPF_CGROUP_SOCK_OPS},
		{"sysctl", linux.BPF_PROG_TYPE_CGROUP_SYSCTL, linux.BPF_CGROUP_SYSCTL},
		{"xdp/", linux.BPF_PROG_TYPE_XDP, censusUnspec},
	}
	censusPlatTypes = []censusSecType{
		{"kprobe/", linux.BPF_PROG_TYPE_KPROBE, censusUnspec},
		{"kretprobe/", linux.BPF_PROG_TYPE_KPROBE, censusUnspec},
		{"perf_event/", linux.BPF_PROG_TYPE_PERF_EVENT, censusUnspec},
		{"skfilter/", linux.BPF_PROG_TYPE_SOCKET_FILTER, censusUnspec},
		{"tracepoint/", linux.BPF_PROG_TYPE_TRACEPOINT, censusUnspec},
		{"uprobe/", linux.BPF_PROG_TYPE_KPROBE, censusUnspec},
		{"uretprobe/", linux.BPF_PROG_TYPE_KPROBE, censusUnspec},
	}
)

// censusMapDef is struct bpf_map_def of Connectivity's bpf_map_def.h (120
// bytes), censusProgDef struct bpf_prog_def (92 bytes).
type censusMapDef struct {
	typ, keySize, valueSize, maxEntries, flags, zero uint32
	blMin, blMax, minKver, maxKver                   uint32
	pinSubdir                                        string
	shared                                           bool
	ignore                                           uint8
}

type censusProgDef struct {
	minKver, maxKver uint32
	optional         bool
	ignore           uint8
	blMin, blMax     uint32
	pinSubdir        string
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// readMapDef reads a def of the object's size, over the defaults of a def
// that is shorter than the struct.
func readMapDef(b []byte, size int) censusMapDef {
	var buf [120]byte
	binary.LittleEndian.PutUint32(buf[36:], 0x10000)    // bl_max
	binary.LittleEndian.PutUint32(buf[44:], 0xffffffff) // max_kver
	copy(buf[:], b[:min(size, len(buf))])
	u := func(o int) uint32 { return binary.LittleEndian.Uint32(buf[o:]) }
	return censusMapDef{u(0), u(4), u(8), u(12), u(16), u(20), u(32), u(36), u(40), u(44),
		cstr(buf[80:112]), buf[112] != 0, buf[113]}
}

func readProgDef(b []byte, size int) censusProgDef {
	var buf [92]byte
	binary.LittleEndian.PutUint32(buf[24:], 0x10000) // bl_max
	copy(buf[:], b[:min(size, len(buf))])
	u := func(o int) uint32 { return binary.LittleEndian.Uint32(buf[o:]) }
	return censusProgDef{u(8), u(12), buf[16] != 0, buf[17], u(20), u(24), cstr(buf[60:92])}
}

// censusObj is a parsed object: sections by name, and the symbols in the
// order of the loaders' sorted symbol table.
type censusObj struct {
	f    *elf.File
	syms []elf.Symbol // the symtab without the null symbol: index i is symbol i+1
}

func (o *censusObj) section(name string) (int, []byte) {
	for i, s := range o.f.Sections {
		if s.Name == name {
			d, err := s.Data()
			if err != nil {
				return i, nil
			}
			return i, d
		}
	}
	return -1, nil
}

func (o *censusObj) u32(name string, def uint32) uint32 {
	if _, d := o.section(name); len(d) >= 4 {
		return binary.LittleEndian.Uint32(d)
	}
	return def
}

// symsOf is cen_syms_of: the symbols of section sec (of type typ unless
// typ < 0) ordered by value.
func (o *censusObj) symsOf(sec int, typ int) []elf.Symbol {
	var out []elf.Symbol
	for _, s := range o.syms {
		if int(s.Section) == sec && (typ < 0 || int(elf.ST_TYPE(s.Info)) == typ) {
			out = append(out, s)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	return out
}

// censusProg is a selected code section.
type censusProg struct {
	section string // the name in the object
	name    string // with '/' replaced by '_'
	typ     linux.BPFProgramType
	attach  linux.BPFAttachType
	notype  bool
	insns   []linux.EBPFInstruction
	rel     []byte
	def     *censusProgDef
}

type censusResult struct {
	id      string // "<object>:<section>"
	verdict string // ok, fail, notype
	prog    *censusProg
	req     *Request // for ok and fail
	err     error
	log     string
	badFD   bool // a map of its relocations was skipped (fd -1)
}

type censusRun struct {
	kvers uint32
	// pins is the in-process "bpffs": shared maps and programs.
	pinMaps  map[string]int // pin path -> fd
	pinProgs map[string]bool
	fds      []maps.Map // the fake map fds
	results  []censusResult
	// failures of maps (and objects): none are expected.
	maps []string
}

func (c *censusRun) atLeast(a, b, d uint32) bool { return c.kvers >= kv(a, b, d) }

func censusIgnored(ign uint8) bool { return ign&(ignoreUserdebug|ignoreX86_64) != 0 }

func knownSubdir(s string) bool {
	switch s {
	case "", "tethering/", "net_private/", "net_shared/", "netd_readonly/", "netd_shared/":
		return true
	}
	return false
}

// objName is pathToObjName: the basename without ".o" and "@suffix".
func objName(rel string) string {
	b := rel[strings.LastIndex(rel, "/")+1:]
	if i := strings.LastIndex(b, "."); i >= 0 {
		b = b[:i]
	}
	if i := strings.LastIndex(b, "@"); i >= 0 {
		b = b[:i]
	}
	return b
}

func gplCompatible(l string) bool {
	switch l {
	case "GPL", "GPL v2", "GPL and additional rights", "Dual BSD/GPL", "Dual MIT/GPL", "Dual MPL/GPL":
		return true
	}
	return false
}

func (c *censusRun) mapFD(m maps.Map) int {
	c.fds = append(c.fds, m)
	return len(c.fds) - 1
}

// createMaps is cen_create_maps: the fd of each map symbol, -1 for a map
// the loader skips.
func (c *censusRun) createMaps(o *censusObj, rel string, platform bool, prefix string, size int) (names []string, mfd []int, err error) {
	mi, md := o.section("maps")
	if mi < 0 {
		return nil, nil, nil
	}
	if size == 0 || len(md)%size != 0 {
		return nil, nil, fmt.Errorf("maps section of %s is unreadable", rel)
	}
	syms := o.symsOf(mi, -1)
	count := len(md) / size
	obj := objName(rel)
	for i, s := range syms {
		names = append(names, s.Name)
		mfd = append(mfd, -1)
		if i >= count {
			c.maps = append(c.maps, rel+" "+s.Name+": no def")
			continue
		}
		d := readMapDef(md[i*size:], size)
		if d.zero != 0 {
			c.maps = append(c.maps, rel+" "+s.Name+": zero != 0")
			continue
		}
		if !platform && (censusLoaderVer < d.blMin || censusLoaderVer >= d.blMax) {
			continue
		}
		if c.kvers < d.minKver || c.kvers >= d.maxKver {
			continue
		}
		if !platform && censusIgnored(d.ignore) {
			continue
		}
		typ := linux.BPFMapType(d.typ)
		if typ == linux.BPF_MAP_TYPE_DEVMAP && !c.atLeast(4, 14, 0) {
			typ = linux.BPF_MAP_TYPE_ARRAY
		}
		if typ == linux.BPF_MAP_TYPE_DEVMAP_HASH && !c.atLeast(5, 4, 0) {
			typ = linux.BPF_MAP_TYPE_HASH
		}
		maxEntries := d.maxEntries
		if typ == linux.BPF_MAP_TYPE_RINGBUF && maxEntries < censusPageSize {
			maxEntries = censusPageSize
		}
		sub := ""
		if !platform {
			if !knownSubdir(d.pinSubdir) {
				c.maps = append(c.maps, rel+" "+s.Name+": ENOTDIR")
				continue
			}
			if sub = d.pinSubdir; sub == "" {
				sub = prefix
			}
		}
		who := obj
		if d.shared {
			who = ""
		}
		pin := sub + "map_" + who + "_" + s.Name
		// The kernel adds BPF_F_RDONLY_PROG to the flags of a devmap.
		flags := d.flags
		if typ == linux.BPF_MAP_TYPE_DEVMAP || typ == linux.BPF_MAP_TYPE_DEVMAP_HASH {
			flags |= linux.BPF_F_RDONLY_PROG
		}
		spec := maps.Spec{Type: typ, KeySize: d.keySize, ValueSize: d.valueSize, MaxEntries: maxEntries, Flags: flags}
		if fd, ok := c.pinMaps[pin]; ok {
			// map_matches: the existing map has the def's attributes.
			have := c.fds[fd].Spec()
			if c.atLeast(4, 14, 0) && (have.Type != typ || have.KeySize != d.keySize ||
				have.ValueSize != d.valueSize || have.MaxEntries != maxEntries || have.Flags != flags) {
				c.maps = append(c.maps, rel+" "+s.Name+": mismatch")
				continue
			}
			mfd[i] = fd
			continue
		}
		fd := c.mapFD(&testMap{spec})
		c.pinMaps[pin] = fd
		mfd[i] = fd
	}
	return names, mfd, nil
}

// readCode is cen_read_code: the selected code sections, in section order.
func (c *censusRun) readCode(o *censusObj, platform bool, defSize int) ([]*censusProg, error) {
	pi, pd := o.section("progs")
	if pd == nil || defSize == 0 || len(pd)%defSize != 0 {
		return nil, errors.New("progs section is unreadable")
	}
	npd := len(pd) / defSize
	pnames := o.symsOf(pi, -1)
	types := censusNetTypes
	if platform {
		types = censusPlatTypes
	}
	var out []*censusProg
	for i, s := range o.f.Sections {
		p := &censusProg{section: s.Name}
		found := false
		for _, t := range types {
			if strings.HasPrefix(s.Name, t.prefix) {
				p.typ, p.attach, found = t.typ, t.attach, true
				break
			}
		}
		if !found {
			if !platform || !strings.HasPrefix(s.Name, "fuse/") {
				continue
			}
			// The type comes from a file only an Android kernel has.
			p.notype = true
		}
		data, err := s.Data()
		if err != nil || len(data) == 0 {
			continue
		}
		p.name = strings.ReplaceAll(s.Name, "/", "_")
		for k := 0; k+8 <= len(data); k += 8 {
			p.insns = append(p.insns, linux.EBPFInstruction{Code: data[k], Registers: data[k+1],
				Offset:    int16(binary.LittleEndian.Uint16(data[k+2:])),
				Immediate: int32(binary.LittleEndian.Uint32(data[k+4:]))})
		}
		fn := o.symsOf(i, int(elf.STT_FUNC))
		if len(fn) == 0 {
			// As the loaders: no function symbol ends the scan.
			return out, nil
		}
		for k, ps := range pnames {
			if k < npd && ps.Name == fn[0].Name+"_def" {
				d := readProgDef(pd[k*defSize:], defSize)
				p.def = &d
				break
			}
		}
		if i+1 < len(o.f.Sections) && o.f.Sections[i+1].Name == ".rel"+s.Name {
			p.rel, _ = o.f.Sections[i+1].Data()
		}
		out = append(out, p)
	}
	return out, nil
}

// applyRelo is cen_apply_relo: every relocated ld_imm64 gets its map's fd.
func applyRelo(o *censusObj, p *censusProg, names []string, mfd []int) {
	for off := 0; off+16 <= len(p.rel); off += 16 {
		rOff := binary.LittleEndian.Uint64(p.rel[off:])
		sym := int(binary.LittleEndian.Uint64(p.rel[off+8:]) >> 32)
		if sym < 1 || sym > len(o.syms) {
			return
		}
		sname := o.syms[sym-1].Name
		for j, n := range names {
			if n != sname {
				continue
			}
			idx := int(rOff / 8)
			if idx < len(p.insns) && p.insns[idx].Code == ebpf.ClassLD|ebpf.ModeIMM|ebpf.SizeDW {
				p.insns[idx].Immediate = int32(mfd[j])
				p.insns[idx].Registers = p.insns[idx].Registers&0xf | ebpf.PseudoMapFD<<4
			}
			break
		}
	}
}

// loadObject is cen_load_object.
func (c *censusRun) loadObject(t testing.TB, dir, rel string) {
	t.Helper()
	platform := !strings.HasPrefix(rel, "apex/")
	prefix := ""
	if !platform {
		d := filepath.ToSlash(filepath.Dir(rel))
		last := d[strings.LastIndex(d, "/")+1:]
		prefix = last + "/"
		if last == "bpf" {
			prefix = "tethering/"
		}
	}
	f, err := elf.Open(filepath.Join(dir, rel))
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	defer f.Close()
	syms, _ := f.Symbols()
	o := &censusObj{f: f, syms: syms}
	_, lic := o.section("license")
	license := cstr(lic)

	mapSize, progSize := 120, 92
	if !platform {
		blMin := o.u32("bpfloader_min_ver", 0)
		blMax := o.u32("bpfloader_max_ver", 0x10000)
		blReq := o.u32("bpfloader_min_required_ver", 0)
		nbl := o.u32("netbpfload_min_ver", 0)
		mapSize = int(o.u32("size_of_bpf_map_def", 32))
		progSize = int(o.u32("size_of_bpf_prog_def", 20))
		if censusLoaderVer < nbl || censusLoaderVer < blMin || censusLoaderVer >= blMax {
			return
		}
		if censusLoaderVer < blReq || mapSize < 32 || progSize < 20 {
			t.Errorf("%s: required loader version", rel)
			return
		}
	}
	progs, err := c.readCode(o, platform, progSize)
	if err != nil {
		t.Errorf("%s: %v", rel, err)
		return
	}
	names, mfd, err := c.createMaps(o, rel, platform, prefix, mapSize)
	if err != nil {
		t.Errorf("%v", err)
		return
	}
	obj := objName(rel)
	for _, p := range progs {
		applyRelo(o, p, names, mfd)
		res := censusResult{id: rel + ":" + p.section, prog: p}
		d := p.def
		switch {
		case d == nil:
			res.verdict, res.err = "fail", linuxerr.EINVAL
		case c.kvers < d.minKver || c.kvers >= d.maxKver,
			!platform && (censusLoaderVer < d.blMin || censusLoaderVer >= d.blMax),
			!platform && censusIgnored(d.ignore):
			continue
		case !platform && !knownSubdir(d.pinSubdir):
			res.verdict, res.err = "fail", linuxerr.ENOTDIR
		case p.notype:
			res.verdict = "notype"
		}
		if res.verdict == "" {
			pname := p.name
			if i := strings.LastIndex(pname, "$"); i >= 0 {
				pname = pname[:i] // "$variant": the first selected one wins the pin
			}
			sub := ""
			if !platform {
				if sub = d.pinSubdir; sub == "" {
					sub = prefix
				}
			}
			pin := sub + "prog_" + obj + "_" + pname
			if c.pinProgs[pin] {
				continue // reuse
			}
			c.pinProgs[pin] = true
			res.verdict = "ok"
			res.req = &Request{
				Type:           p.typ,
				ExpectedAttach: p.attach,
				Insns:          p.insns,
				GPL:            gplCompatible(license),
				NCPU:           4,
				LogLevel:       1,
				LogSize:        censusLogSize,
				MapByFD: func(fd int32) (maps.Map, error) {
					if fd < 0 || int(fd) >= len(c.fds) {
						return nil, linuxerr.EBADF
					}
					return c.fds[fd], nil
				},
			}
			for i := range p.insns {
				in := &p.insns[i]
				if in.Code == ebpf.ClassLD|ebpf.ModeIMM|ebpf.SizeDW {
					if in.Registers>>4 == ebpf.PseudoMapFD && in.Immediate < 0 {
						res.badFD = true
					}
					i++
				}
			}
		}
		c.results = append(c.results, res)
	}
}

func readCensusKnown(t *testing.T) map[string]bool {
	t.Helper()
	known := map[string]bool{}
	f, err := os.Open(filepath.Join("testdata", "census_known_failures.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" && !strings.HasPrefix(l, "#") {
			known[strings.Split(l, "\t")[0]] = true
		}
	}
	return known
}

// censusFiles are the objects of test/ebpf-census/elf, sorted.
func censusFiles(t testing.TB) (dir string, files []string) {
	t.Helper()
	dir = filepath.Join("..", "..", "..", "test", "ebpf-census", "elf")
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".o") {
			r, _ := filepath.Rel(dir, p)
			files = append(files, filepath.ToSlash(r))
		}
		return err
	})
	if err != nil || len(files) != 18 {
		t.Fatalf("census objects: %d files, %v", len(files), err)
	}
	sort.Strings(files)
	return dir, files
}

// loadCensus selects the programs of all objects as the loaders do at kvers.
func loadCensus(t testing.TB, kvers uint32) *censusRun {
	dir, files := censusFiles(t)
	c := &censusRun{kvers: kvers, pinMaps: map[string]int{}, pinProgs: map[string]bool{}}
	for _, rel := range files {
		c.loadObject(t, dir, rel)
	}
	return c
}

func TestCensus(t *testing.T) {
	known := readCensusKnown(t)
	seen := map[string]bool{}

	for _, v := range []struct {
		name                    string
		kvers                   uint32
		selected, accepted, bad int
	}{
		{"6.6.0", kv(6, 6, 0), 63, 61, 1},
		{"4.19.0", kv(4, 19, 0), 42, 32, 9},
	} {
		c := loadCensus(t, v.kvers)
		for _, m := range c.maps {
			t.Errorf("%s: map: %s", v.name, m)
		}
		selected, accepted, rejected, notype, loops := 0, 0, 0, 0, 0
		for _, r := range c.results {
			if r.verdict == "notype" {
				notype++
				if !strings.HasPrefix(r.prog.section, "fuse/") {
					t.Errorf("%s %s: no type", v.name, r.id)
				}
				continue
			}
			selected++
			key := v.name + " " + r.id
			seen[key] = true
			if r.req == nil {
				t.Errorf("%s: the loader fails it: %v", key, r.err)
				rejected++
				continue
			}
			res, buf, verr := Verify(r.req)
			log := string(buf)
			// ADR 0080: no census loop needs may_goto, every one has a trip count.
			if verr == nil && res != nil && len(res.Guarded) != 0 {
				t.Errorf("%s: guarded loops at insns %v", key, res.Guarded)
			}
			// The native verdicts: the uprobe fails with EACCES at both the
			// versions that load it, a program with a skipped map with EBADF.
			wantErr := error(nil)
			switch {
			case r.badFD:
				wantErr = linuxerr.EBADF
			case strings.HasSuffix(r.id, ":uprobe/update_device_idle_temp_allowlist"):
				wantErr = linuxerr.EACCES
			}
			switch {
			case known[key] && verr != nil && wantErr == nil:
				// What the verifier does not accept yet.
				loops++
				continue
			case known[key]:
				t.Errorf("%s: listed in census_known_failures.txt, now: %v", key, verr)
			}
			if wantErr == nil {
				if verr != nil {
					t.Errorf("%s: rejected with %v, want accepted\n%s", key, verr, tail(log, 6))
					rejected++
				} else {
					accepted++
				}
				continue
			}
			rejected++
			if verr == nil || errnoOf(verr) != errnoOf(wantErr) {
				t.Errorf("%s: got %v, want %v\n%s", key, verr, wantErr, tail(log, 6))
			} else if wantErr == linuxerr.EACCES && !strings.Contains(log, "off=248") {
				t.Errorf("%s: log lacks off=248\n%s", key, tail(log, 6))
			}
		}
		t.Logf("%s: selected %d, accepted %d, rejected %d, known failures %d, no type %d",
			v.name, selected, accepted, rejected, loops, notype)
		if selected+notype != v.selected {
			t.Errorf("%s: %d programs selected, want %d", v.name, selected+notype, v.selected)
		}
		if accepted+loops != v.accepted {
			t.Errorf("%s: %d accepted and %d known failures, want %d accepted in all", v.name, accepted, loops, v.accepted)
		}
		if rejected != v.bad {
			t.Errorf("%s: %d rejected, want %d", v.name, rejected, v.bad)
		}
		if notype != 1 {
			t.Errorf("%s: %d programs without a type, want 1 (fuse/media)", v.name, notype)
		}
	}
	for k := range known {
		if !seen[k] {
			t.Errorf("%s: listed in census_known_failures.txt but not selected", k)
		}
	}
}

// tail is the last n lines of a log.
func tail(s string, n int) string {
	l := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}
