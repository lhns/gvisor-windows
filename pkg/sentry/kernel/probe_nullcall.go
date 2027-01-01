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

//go:build amd64

package kernel

// (probe only, never merged) The nullcall probe: zygote calls address 0 through
// `call *0x18(%rdi)` (an ArtMethod's quick entry point) on the Windows engine. At
// such a fault the Sentry's view of the memory at %rdi (the memory file, not the
// stub's view), its vma and pma, and the memory syscalls that touched it.

import (
	"fmt"
	golog "log"
	"strings"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/mm"
)

var probeNullN atomic.Int32

func probeHex(b []byte) string {
	var s strings.Builder
	for i, c := range b {
		if i > 0 && i%32 == 0 {
			s.WriteString(" |")
		}
		fmt.Fprintf(&s, " %02x", c)
	}
	return s.String()
}

// probeSyscall records the memory syscalls (and bulk reads, and userfaultfd
// ioctls) in the mm's ring.
func (t *Task) probeSyscall(sysno uintptr, args arch.SyscallArguments, rval uintptr, err error) {
	switch sysno {
	case 0, 9, 10, 11, 16, 17, 25, 28:
	default:
		return
	}
	a := func(i int) uint64 { return args[i].Uint64() }
	if (sysno == 16 && (a(1)>>8)&0xff != 0xaa) || ((sysno == 0 || sysno == 17) && a(2) < 4096) {
		return
	}
	m := t.MemoryManager()
	if m == nil {
		return
	}
	op := mm.ProbeOp{}
	res := fmt.Sprintf("= %#x", rval)
	if err != nil {
		res = fmt.Sprintf("= %v", err)
	}
	switch sysno {
	case 9: // mmap
		if err != nil {
			return
		}
		op.Lo, op.Hi = uint64(rval), uint64(rval)+a(1)
		name := ""
		if fd := int32(a(4)); fd >= 0 && a(3)&0x20 == 0 {
			if f := t.GetFile(fd); f != nil {
				name = f.MappedName(t)
				f.DecRef(t)
			}
		}
		op.Text = fmt.Sprintf("mmap(%#x, %#x, prot %#x, flags %#x, fd %d %q, off %#x) %s", a(0), a(1), a(2), a(3), int32(a(4)), name, a(5), res)
	case 10, 11, 28: // mprotect, munmap, madvise
		op.Lo, op.Hi = a(0), a(0)+a(1)
		n := map[uintptr]string{10: "mprotect", 11: "munmap", 28: "madvise"}[sysno]
		op.Text = fmt.Sprintf("%s(%#x, %#x, %#x) %s", n, a(0), a(1), a(2), res)
	case 25: // mremap
		op.Lo, op.Hi = a(0), a(0)+a(1)
		if err == nil {
			op.Lo2, op.Hi2 = uint64(rval), uint64(rval)+a(2)
		}
		op.Text = fmt.Sprintf("mremap(%#x, %#x, %#x, flags %#x, new %#x) %s", a(0), a(1), a(2), a(3), a(4), res)
	case 0, 17: // read, pread64
		if a(2) < 4096 {
			return
		}
		op.Lo, op.Hi = a(1), a(1)+uint64(rval)
		name := ""
		if f := t.GetFile(int32(a(0))); f != nil {
			name = f.MappedName(t)
			f.DecRef(t)
		}
		op.Text = fmt.Sprintf("read%s(fd %d %q, %#x, %#x, off %#x) %s", map[uintptr]string{0: "", 17: "64"}[sysno], int32(a(0)), name, a(1), a(2), a(3), res)
	case 16: // ioctl: userfaultfd's (type 0xaa); the range is the struct's first fields
		if (a(1)>>8)&0xff != 0xaa {
			return
		}
		var b [24]byte
		if _, e := t.CopyInBytes(hostarch.Addr(a(2)), b[:]); e != nil {
			return
		}
		u := func(i int) uint64 {
			var v uint64
			for j := 7; j >= 0; j-- {
				v = v<<8 | uint64(b[i*8+j])
			}
			return v
		}
		// UFFDIO_COPY/MOVE {dst, src, len}; ZEROPAGE/REGISTER/CONTINUE/WAKE {start, len}.
		nr := a(1) & 0xff
		lo, l := u(0), u(1)
		if nr == 3 || nr == 5 { // COPY, MOVE
			l = u(2)
		}
		op.Lo, op.Hi = lo, lo+l
		op.Text = fmt.Sprintf("uffd ioctl(fd %d, nr %#x, {%#x, %#x, %#x}) %s", int32(a(0)), nr, u(0), u(1), u(2), res)
	default:
		return
	}
	op.Text = fmt.Sprintf("tid %d: %s", t.ThreadID(), op.Text)
	m.ProbeRecord(op)
}

// probeNullCall logs what the Sentry sees at a jump to a low address.
func (t *Task) probeNullCall(addr hostarch.Addr) {
	if probeNullN.Add(1) > 6 {
		return
	}
	r := &t.Arch().Regs
	p := func(f string, v ...any) { golog.Printf("sentry: nullcall "+f, v...) }
	p("pid %d tid %d %q at %#x: rax %#x rbx %#x rcx %#x rdx %#x rsi %#x rdi %#x rbp %#x rsp %#x r8 %#x r9 %#x r10 %#x r11 %#x r12 %#x r13 %#x r14 %#x r15 %#x", t.TGIDInRoot(), t.ThreadID(), t.Name(), addr,
		r.Rax, r.Rbx, r.Rcx, r.Rdx, r.Rsi, r.Rdi, r.Rbp, r.Rsp, r.R8, r.R9, r.R10, r.R11, r.R12, r.R13, r.R14, r.R15)
	m := t.MemoryManager()
	show := func(what string, a uint64, lo, n int) {
		b := make([]byte, n)
		got, err := t.CopyInBytes(hostarch.Addr(a-uint64(lo)), b)
		p("%s: Sentry bytes at %#x-%#x (%d read, %v):%s", what, a, lo, got, err, probeHex(b[:got]))
	}
	rdi := r.Rdi
	show("rdi", rdi, 0x40, 0x100)
	show("r12 (dex pc?)", r.R12, 0, 16)
	if ret := make([]byte, 8); true {
		if _, err := t.CopyInBytes(hostarch.Addr(r.Rsp), ret); err == nil {
			var v uint64
			for j := 7; j >= 0; j-- {
				v = v<<8 | uint64(ret[j])
			}
			show("return address", v, 16, 24)
		}
	}
	// The code the entry point and data_ lead to (the Sentry's view is the
	// original, unpatched bytes), its vma, and for `jmp|call *%gs:off` the Thread
	// field at the guest's %gs base.
	if eb := make([]byte, 16); true {
		if _, err := t.CopyInBytes(hostarch.Addr(rdi+0x10), eb); err == nil {
			le := func(b []byte) uint64 {
				var v uint64
				for j := 7; j >= 0; j-- {
					v = v<<8 | uint64(b[j])
				}
				return v
			}
			for i, what := range []string{"data_", "entry"} {
				a := le(eb[8*i:])
				show("code "+what, a, 16, 48)
				vl, _, _, pl := m.ProbeDescribe(t, hostarch.Addr(a))
				p("code %s %#x: vma %s; pma %s", what, a, vl, pl)
				c := make([]byte, 8)
				if _, err := t.CopyInBytes(hostarch.Addr(a), c); err == nil && c[0] == 0x65 && c[1] == 0xff && (c[2] == 0x14 || c[2] == 0x24) && c[3] == 0x25 {
					off := uint64(c[4]) | uint64(c[5])<<8 | uint64(c[6])<<16 | uint64(c[7])<<24
					f := make([]byte, 8)
					_, ferr := t.CopyInBytes(hostarch.Addr(r.Gs_base+off), f)
					p("code %s: %%gs jmp/call off %#x: Thread (gs_base %#x) field %#x (%v)", what, off, r.Gs_base, le(f), ferr)
				}
			}
		}
	}
	pg := rdi &^ 0xfff
	page := make([]byte, 4096)
	got, err := t.CopyInBytes(hostarch.Addr(pg), page)
	nz, eps, eps0 := 0, 0, 0
	for _, c := range page[:got] {
		if c != 0 {
			nz++
		}
	}
	// The entry points of the ArtMethods in step with rdi (32 bytes each).
	for i := int((rdi + 0x18 - pg) % 32); i+8 <= got; i += 32 {
		eps++
		z := true
		for _, c := range page[i : i+8] {
			z = z && c == 0
		}
		if z {
			eps0++
		}
	}
	p("page %#x (Sentry): %d read (%v), %d nonzero bytes; qwords at the entry-point phase of rdi: %d, %d zero", pg, got, err, nz, eps, eps0)
	vl, lo, hi, pl := m.ProbeDescribe(t, hostarch.Addr(rdi))
	p("vma at rdi: %s", vl)
	p("pma at rdi: %s", pl)
	if probeNullN.Load() == 1 {
		for _, l := range m.ProbeMaps(t, lo-(16<<20), hi+(16<<20), 60) {
			p("maps near rdi: %s", l)
		}
	}
	ops, total := m.ProbeOpsOverlapping(pg, pg+4096, 40)
	p("ops on the page of rdi: %d (of %d recorded)", len(ops), total)
	for _, op := range ops {
		p("  page op #%d %s", op.Seq, op.Text)
	}
	ops, _ = m.ProbeOpsOverlapping(uint64(lo), uint64(hi), 40)
	p("ops on the vma of rdi: %d (last 40)", len(ops))
	for _, op := range ops {
		p("  vma op #%d %s", op.Seq, op.Text)
	}
}

var probeLowN atomic.Int32

// probeLowFault logs a read or write fault below 16 MiB that mm does not handle,
// from a file-backed r-x vma (zygote: SEGV_MAPERR at 0x100002 in boot.oat's
// InetAddressHolder.init+19): registers, the original bytes around rip (the stub's
// patched ones: "winstub: lowfault"), the vma and pma, and the Thread field of every
// absolute %gs operand (65 [rex] [0f] op modrm=04|0c|..|3c sib=25 disp32) in them.
func (t *Task) probeLowFault(addr hostarch.Addr) {
	r := &t.Arch().Regs
	m := t.MemoryManager()
	if m == nil {
		return
	}
	vl, vlo, vhi, pl := m.ProbeDescribe(t, hostarch.Addr(r.Rip))
	if !strings.Contains(vl, " r-xp ") && !strings.Contains(vl, " r-xs ") || !strings.Contains(vl, "/") {
		return
	}
	if probeLowN.Add(1) > 3 {
		return
	}
	p := func(f string, v ...any) { golog.Printf("sentry: lowfault "+f, v...) }
	p("pid %d tid %d %q rip %#x addr %#x: rax %#x rbx %#x rcx %#x rdx %#x rsi %#x rdi %#x rbp %#x rsp %#x r8 %#x r9 %#x r10 %#x r11 %#x r12 %#x r13 %#x r14 %#x r15 %#x fs_base %#x gs_base %#x", t.TGIDInRoot(), t.ThreadID(), t.Name(), r.Rip, addr,
		r.Rax, r.Rbx, r.Rcx, r.Rdx, r.Rsi, r.Rdi, r.Rbp, r.Rsp, r.R8, r.R9, r.R10, r.R11, r.R12, r.R13, r.R14, r.R15, r.Fs_base, r.Gs_base)
	p("vma at rip: %s", vl)
	p("pma at rip: %s", pl)
	lo, hi := max(r.Rip-256, uint64(vlo)), min(r.Rip+256, uint64(vhi))
	b := make([]byte, hi-lo)
	got, err := t.CopyInBytes(hostarch.Addr(lo), b)
	if got < len(b) {
		p("Sentry bytes [%#x,%#x): %d read (%v)", lo, hi, got, err)
	}
	b = b[:got]
	for i := 0; i < len(b); i += 64 {
		a := lo + uint64(i)
		p("orig %#x rip%+d:%s", a, int64(a)-int64(r.Rip), probeHex(b[i:min(i+64, len(b))]))
	}
	le := func(x []byte) uint64 {
		var v uint64
		for j := len(x) - 1; j >= 0; j-- {
			v = v<<8 | uint64(x[j])
		}
		return v
	}
	for i := 0; i < len(b); i++ {
		if b[i] != 0x65 {
			continue
		}
		j := i + 1
		if j < len(b) && b[j]&0xf0 == 0x40 {
			j++
		}
		if j < len(b) && b[j] == 0x0f {
			j++
		}
		j++ // opcode
		if j+6 > len(b) || b[j]&0xc7 != 0x04 || b[j+1] != 0x25 {
			continue
		}
		off := le(b[j+2 : j+6])
		f := make([]byte, 8)
		_, ferr := t.CopyInBytes(hostarch.Addr(r.Gs_base+off), f)
		a := lo + uint64(i)
		p("%%gs at %#x rip%+d (% x): off %#x, Thread field %#x (%v)", a, int64(a)-int64(r.Rip), b[i:j+6], off, le(f), ferr)
	}
	if s := make([]byte, 32); true {
		if n, _ := t.CopyInBytes(hostarch.Addr(r.Rsp), s); n == 32 {
			p("stack at rsp: %#x %#x %#x %#x", le(s[0:8]), le(s[8:16]), le(s[16:24]), le(s[24:32]))
		}
	}
}
