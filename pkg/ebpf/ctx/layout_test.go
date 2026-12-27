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
	"bufio"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

type member struct {
	name      string
	off, size uint32
	count     uint32 // array length, 1 otherwise
	elem      uint32
}

type record struct {
	size    uint32
	members []member
}

var (
	lineRE   = regexp.MustCompile(`^\s*(\d+)(:\d+-\d+)? \|(\s+)(.*)$`)
	sizeofRE = regexp.MustCompile(`^\s*\| \[sizeof=(\d+),`)
	arrayRE  = regexp.MustCompile(`^(\w+)\[(\d+)\]$`)
)

func scalarSize(t string) uint32 {
	switch t {
	case "__u8", "char":
		return 1
	case "__u16", "__be16":
		return 2
	case "__u32", "__s32", "__be32":
		return 4
	}
	return 8 // __u64, pointers
}

// parseLayouts reads the clang record layouts of the named structs.
func parseLayouts(t *testing.T, want ...string) map[string]*record {
	t.Helper()
	f, err := os.Open("testdata/layouts.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	wanted := map[string]bool{}
	for _, w := range want {
		wanted["struct "+w] = true
	}
	recs := map[string]*record{}
	var cur *record
	unionPending := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if m := sizeofRE.FindStringSubmatch(line); m != nil {
			if cur != nil {
				n, _ := strconv.Atoi(m[1])
				cur.size = uint32(n)
			}
			cur = nil
			continue
		}
		m := lineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		indent, text := len(m[3]), strings.TrimSpace(m[4])
		switch {
		case indent == 1:
			cur = nil
			if wanted[text] {
				cur = &record{}
				recs[strings.TrimPrefix(text, "struct ")] = cur
			}
		case cur == nil || m[2] != "":
			// Not wanted, or a bitfield (padding).
		case indent == 3 && strings.HasPrefix(text, "union "):
			unionPending = true
		case indent == 5 && unionPending:
			unionPending = false
			fs := strings.Fields(text)
			off, _ := strconv.Atoi(m[1])
			cur.members = append(cur.members, member{name: fs[len(fs)-1], off: uint32(off), size: 8, count: 1, elem: 8})
		case indent == 3:
			fs := strings.Fields(text)
			if len(fs) < 2 {
				continue
			}
			off, _ := strconv.Atoi(m[1])
			mem := member{name: fs[len(fs)-1], off: uint32(off), count: 1}
			ty := fs[0]
			if am := arrayRE.FindStringSubmatch(ty); am != nil {
				n, _ := strconv.Atoi(am[2])
				mem.count = uint32(n)
				ty = am[1]
			}
			mem.elem = scalarSize(ty)
			mem.size = mem.elem * mem.count
			cur.members = append(cur.members, mem)
		}
	}
	for _, w := range want {
		if recs[w] == nil || recs[w].size == 0 {
			t.Fatalf("layout of struct %s not found", w)
		}
	}
	return recs
}

// fieldMember resolves a field name like "cb[2]" or "dst_port" to its
// member and the element index.
var idxRE = regexp.MustCompile(`^(\w+)\[(\d+)\]$`)

func TestLayouts(t *testing.T) {
	structs := map[string]struct {
		table  *Table
		fields []Field
	}{
		"__sk_buff":     {&schedClsTable, skbFields},
		"xdp_md":        {&xdpTable, xdpFields},
		"bpf_sock":      {&cgroupSockTable, sockFields},
		"bpf_sock_addr": {&cgroupSockAddrTable, sockAddrFields},
		"bpf_sockopt":   {&cgroupSockoptTable, sockoptFields},
	}
	recs := parseLayouts(t, "__sk_buff", "xdp_md", "bpf_sock", "bpf_sock_addr", "bpf_sockopt")
	for name, s := range structs {
		rec := recs[name]
		if s.table.Size != rec.size {
			t.Errorf("%s: table size %d, layout %d", name, s.table.Size, rec.size)
		}
		byName := map[string]member{}
		for _, m := range rec.members {
			byName[m.name] = m
		}
		covered := map[string]uint32{} // member -> bytes covered by plain fields
		for _, f := range s.fields {
			base, idx, pair := f.Name, uint32(0), false
			if im := idxRE.FindStringSubmatch(f.Name); im != nil {
				base = im[1]
				n, _ := strconv.Atoi(im[2])
				idx = uint32(n)
			} else if i := strings.Index(f.Name, "["); i >= 0 {
				// A wide pair "name[a:b]".
				base, pair = f.Name[:i], true
				a := strings.Split(strings.Trim(f.Name[i:], "[]"), ":")
				n, _ := strconv.Atoi(a[0])
				idx = uint32(n)
			}
			m, ok := byName[base]
			if !ok {
				t.Errorf("%s: field %q has no member in the layout", name, f.Name)
				continue
			}
			if f.Off != m.off+idx*m.elem {
				t.Errorf("%s.%s: offset %d, layout %d", name, f.Name, f.Off, m.off+idx*m.elem)
			}
			wantSize := m.elem
			if pair {
				wantSize = 2 * m.elem
			}
			if f.Size != wantSize {
				t.Errorf("%s.%s: size %d, layout %d", name, f.Name, f.Size, wantSize)
			}
			if !f.Wide {
				covered[base] += f.Size
			}
		}
		for _, m := range rec.members {
			if m.name == "flow_keys" {
				continue // never accessible for the skb types
			}
			if covered[m.name] != m.size {
				t.Errorf("%s: member %s (%d bytes) covered by %d bytes of fields", name, m.name, m.size, covered[m.name])
			}
		}
	}
}

func TestKprobeSizes(t *testing.T) {
	if KprobeTable("amd64").Size != 168 || KprobeTable("arm64").Size != 336 {
		t.Errorf("pt_regs sizes %d %d", KprobeTable("amd64").Size, KprobeTable("arm64").Size)
	}
	if got := Lookup(linux.BPF_PROG_TYPE_UNSPEC); got != nil {
		t.Errorf("Lookup(UNSPEC) = %v", got)
	}
}
