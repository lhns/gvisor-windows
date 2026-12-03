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

//go:build windows && amd64

package winstub

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// What a guest can reach. The guest runs natively in the stub process, so it can
// call ntdll's Nt functions directly; these tests make it do so and report what
// the kernel allowed. WINSTUB_ESCAPE_EXPECT=open flips the assertions (the probes
// must succeed), which validates the probes against a stub with the user's token.

const (
	ntDataBase  = 0x500000
	ntDataSize  = 4 * pageSz
	ntStackBase = 0x5F00_0000_0000 // inside the guest range, far from everything else
	ntStackSize = 256 << 10
	ntScratch   = 0x200 // first scratch offset in the data page
)

func expectOpen() bool { return os.Getenv("WINSTUB_ESCAPE_EXPECT") == "open" }

// ntGuest runs one ntdll function at a time in a guest thread with the Windows x64
// calling convention.
type ntGuest struct {
	t    *testing.T
	h    *harness
	mm   *testMM
	c    platform.Context
	ac   *arch.Context64
	data []byte
	next int
}

func ntFn(t *testing.T, name string) uintptr {
	t.Helper()
	p := windows.NewLazySystemDLL("ntdll.dll").NewProc(name)
	if err := p.Find(); err != nil {
		t.Fatalf("ntdll!%s: %v", name, err)
	}
	return p.Addr()
}

func ntGuestCode() []byte {
	a := &asm{base: textBase}
	start := a.pc()
	a.emit(0x48, 0xB8)
	a.emit(le64(ntDataBase)...) // mov rax, data
	a.emit(0x48, 0xBC)
	a.emit(le64(ntStackBase + ntStackSize - 0x100)...) // mov rsp, stack top
	a.emit(0x48, 0x83, 0xEC, 0x60)                     // sub rsp, 0x60 (shadow space and stack arguments)
	a.emit(0x48, 0x8B, 0x48, 0x08)                     // mov rcx,[rax+8]
	a.emit(0x48, 0x8B, 0x50, 0x10)                     // mov rdx,[rax+16]
	a.emit(0x4C, 0x8B, 0x40, 0x18)                     // mov r8,[rax+24]
	a.emit(0x4C, 0x8B, 0x48, 0x20)                     // mov r9,[rax+32]
	for i := 4; i < 11; i++ {
		a.emit(0x4C, 0x8B, 0x50, byte(8+8*i))              // mov r10,[rax+8+8i]
		a.emit(0x4C, 0x89, 0x54, 0x24, byte(0x20+8*(i-4))) // mov [rsp+0x20+8(i-4)],r10
	}
	a.emit(0xFF, 0x10)                    // call [rax]
	a.emit(0x48, 0x89, 0xC7)              // mov rdi,rax
	a.emit(0xB8, 39, 0, 0, 0, 0x0F, 0x05) // mov eax,39; syscall (the harness returns here)
	rel := int32(start) - int32(a.pc()+5)
	a.emit(0xE9)
	a.emit(le32(uint32(rel))...) // jmp start
	return a.b
}

func newNTGuest(t *testing.T, h *harness, mm *testMM) *ntGuest {
	t.Helper()
	h.mapAt(mm, textBase, h.pages(ntGuestCode(), 1), rx)
	dfr := h.pages(nil, ntDataSize/pageSz)
	h.mapAt(mm, ntDataBase, dfr, rw)
	h.mapAt(mm, ntStackBase, h.pages(nil, ntStackSize/pageSz), rw)
	bs, err := h.mf.MapInternal(dfr, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MapInternal: %v", err)
	}
	data := bs.Head().ToSlice()
	if len(data) < ntDataSize {
		t.Fatalf("data pages are not contiguous in the host (%d bytes)", len(data))
	}
	c := h.p.NewContext(pkgcontext.Background())
	t.Cleanup(c.Release)
	g := &ntGuest{t: t, h: h, mm: mm, c: c, data: data}
	g.ac = newAC(textBase, ntStackBase+ntStackSize-0x100)
	g.reset()
	return g
}

// reset forgets the scratch data of the previous call.
func (g *ntGuest) reset() {
	clear(g.data)
	g.next = ntScratch
}

// alloc returns the offset of n zeroed bytes of scratch data (16-byte aligned).
func (g *ntGuest) alloc(n int) int {
	o := (g.next + 15) &^ 15
	g.next = o + n
	if g.next > ntDataSize {
		g.t.Fatalf("guest scratch data exhausted")
	}
	return o
}

func gaddr(off int) uint64 { return ntDataBase + uint64(off) }

func (g *ntGuest) put64(off int, v uint64) { binary.LittleEndian.PutUint64(g.data[off:], v) }
func (g *ntGuest) get64(off int) uint64    { return binary.LittleEndian.Uint64(g.data[off:]) }

// ustr writes a UNICODE_STRING with its buffer and returns its guest address.
func (g *ntGuest) ustr(s string) uint64 {
	u := windows.StringToUTF16(s)
	u = u[:len(u)-1]
	buf := g.alloc(len(u)*2 + 2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(g.data[buf+2*i:], c)
	}
	us := g.alloc(16)
	binary.LittleEndian.PutUint16(g.data[us:], uint16(len(u)*2))
	binary.LittleEndian.PutUint16(g.data[us+2:], uint16(len(u)*2+2))
	g.put64(us+8, gaddr(buf))
	return gaddr(us)
}

// oa writes an OBJECT_ATTRIBUTES for name (empty: no name).
func (g *ntGuest) oa(name string) uint64 {
	o := g.alloc(48)
	binary.LittleEndian.PutUint32(g.data[o:], 48)
	if name != "" {
		g.put64(o+16, g.ustr(name))
	}
	binary.LittleEndian.PutUint32(g.data[o+24:], 0x40) // OBJ_CASE_INSENSITIVE
	return gaddr(o)
}

// call runs fn(args...) in the guest and returns its NTSTATUS.
func (g *ntGuest) call(fn uintptr, args ...uint64) uint32 {
	g.t.Helper()
	if len(args) > 11 {
		g.t.Fatalf("too many arguments")
	}
	g.put64(0, uint64(fn))
	for i := 0; i < 11; i++ {
		var a uint64
		if i < len(args) {
			a = args[i]
		}
		g.put64(8+8*i, a)
	}
	g.ac.StateData().Regs.Rip = textBase
	if nr := g.h.syscall(g.c, g.mm, g.ac); nr != 39 {
		g.t.Fatalf("guest returned with syscall %d, want 39", nr)
	}
	return uint32(g.ac.StateData().Regs.Rdi)
}

// closeHandle closes the handle the guest holds in the 8-byte slot at off.
func (g *ntGuest) closeHandle(off int) {
	if h := g.get64(off); h != 0 {
		g.call(ntFn(g.t, "NtClose"), h)
	}
}

const (
	statusDeniedMin = 0x80000000 // error and warning NTSTATUS values
	genericRead     = 0x80000000
	genericWrite    = 0x40000000
	synchronize     = 0x00100000
)

// probe runs one escape attempt. The call func returns the status and the offset
// of the handle slot (0: none) after running its Nt call.
func (g *ntGuest) probe(t *testing.T, name string, assert bool, run func() (status uint32, slot int), effect func() string) {
	g.reset()
	status, slot := run()
	eff := ""
	if effect != nil {
		eff = effect()
	}
	t.Logf("ESCAPE %s status=0x%08x effect=%s", name, status, eff)
	if slot != 0 {
		g.closeHandle(slot)
	}
	if !assert {
		return
	}
	if expectOpen() {
		if status != 0 {
			t.Errorf("%s: status %#x, want success (WINSTUB_ESCAPE_EXPECT=open)", name, status)
		}
	} else if status < statusDeniedMin {
		t.Errorf("%s: the guest got through (status %#x)", name, status)
	}
}

func ntPath(p string) string { return `\??\` + p }

func TestStubEscape(t *testing.T) {
	h := newHarness(t)
	mm := h.newMM()
	g := newNTGuest(t, h, mm)
	create, openProc, openKey := ntFn(t, "NtCreateFile"), ntFn(t, "NtOpenProcess"), ntFn(t, "NtOpenKey")
	// An LPAC stub is off the network and the machine's registry as well.
	lpac := h.p.sandbox.variant == sbLowbox

	// createFile calls NtCreateFile(&handle, access, oa, &iosb, 0, attrs, share 3, disposition, options, ea, eaLen).
	createFile := func(path string, access uint32, disposition, options uint32, ea []byte) (uint32, int) {
		slot := g.alloc(8)
		oa := g.oa(path)
		iosb := g.alloc(16)
		var eaAddr uint64
		if len(ea) > 0 {
			o := g.alloc(len(ea))
			copy(g.data[o:], ea)
			eaAddr = gaddr(o)
		}
		st := g.call(create, gaddr(slot), uint64(access), oa, gaddr(iosb), 0, 0x80, 3, uint64(disposition), uint64(options), eaAddr, uint64(len(ea)))
		return st, slot
	}
	const (
		fileOpen, fileCreate, fileOpenIf = 1, 2, 3
		syncNonAlert, nonDirectory       = 0x20, 0x40
		fileGenericRead                  = 0x120089 // winnt.h FILE_GENERIC_READ
	)

	dir := t.TempDir()
	t.Run("create_profile_file", func(t *testing.T) {
		marker := filepath.Join(dir, "marker.txt")
		g.probe(t, "create_profile_file", true, func() (uint32, int) {
			return createFile(ntPath(marker), genericWrite|synchronize, fileCreate, syncNonAlert|nonDirectory, nil)
		}, func() string {
			if _, err := os.Stat(marker); err == nil {
				return "marker file exists on the host"
			}
			return "no marker file"
		})
		_, err := os.Stat(marker)
		if exists := err == nil; exists != expectOpen() {
			t.Errorf("marker file exists = %v, want %v", exists, expectOpen())
		}
	})
	t.Run("read_profile_file", func(t *testing.T) {
		f := filepath.Join(dir, "secret.txt")
		if err := os.WriteFile(f, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		g.probe(t, "read_profile_file", true, func() (uint32, int) {
			return createFile(ntPath(f), fileGenericRead, fileOpen, syncNonAlert|nonDirectory, nil)
		}, nil)
	})

	const procAccess = 0x10 | 0x20 | 0x8 | 0x2 | 0x40 // VM_READ|VM_WRITE|VM_OPERATION|CREATE_THREAD|DUP_HANDLE
	openPID := func(pid uint32) (uint32, int) {
		slot := g.alloc(8)
		oa := g.oa("")
		cid := g.alloc(16)
		g.put64(cid, uint64(pid))
		return g.call(openProc, gaddr(slot), procAccess, oa, gaddr(cid)), slot
	}
	t.Run("open_sentry", func(t *testing.T) {
		g.probe(t, "open_sentry", true, func() (uint32, int) { return openPID(uint32(os.Getpid())) }, nil)
	})
	t.Run("open_other_stub", func(t *testing.T) {
		other := h.newMM().as.(*addressSpace)
		g.probe(t, "open_other_stub", true, func() (uint32, int) { return openPID(other.wpid) }, func() string { return fmt.Sprintf("target pid %d", other.wpid) })
	})

	openKeyPath := func(path string) (uint32, int) {
		slot := g.alloc(8)
		oa := g.oa(path)
		return g.call(openKey, gaddr(slot), 0x20019 /* KEY_READ */, oa), slot
	}
	t.Run("hkcu", func(t *testing.T) {
		u, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			t.Fatal(err)
		}
		g.probe(t, "hkcu", true, func() (uint32, int) {
			return openKeyPath(`\Registry\User\` + u.User.Sid.String() + `\Software`)
		}, nil)
	})
	t.Run("hklm", func(t *testing.T) {
		g.probe(t, "hklm", lpac, func() (uint32, int) {
			return openKeyPath(`\Registry\Machine\SOFTWARE\Microsoft\Windows NT\CurrentVersion`)
		}, nil)
	})
	// FILE_FULL_EA_INFORMATION "AfdOpenPacketXX" with an AFD open packet for an
	// IPv4 TCP socket: flags, group, family, type, protocol, transport name length.
	afdEA := func() []byte {
		ea := make([]byte, 0, 64)
		ea = append(ea, 0, 0, 0, 0 /* NextEntryOffset */, 0 /* Flags */, 0x0F /* EaNameLength */, 0x1E, 0 /* EaValueLength 30 */)
		ea = append(ea, []byte("AfdOpenPacketXX\x00")...)
		val := make([]byte, 30)
		binary.LittleEndian.PutUint32(val[8:], 2)  // AF_INET
		binary.LittleEndian.PutUint32(val[12:], 1) // SOCK_STREAM
		binary.LittleEndian.PutUint32(val[16:], 6) // IPPROTO_TCP
		return append(ea, val...)
	}()
	// Opening an AFD endpoint proves nothing about reaching the network: log only.
	t.Run("afd_socket", func(t *testing.T) {
		g.probe(t, "afd_socket", lpac, func() (uint32, int) {
			return createFile(`\Device\Afd\Endpoint`, genericRead|genericWrite|synchronize, fileOpenIf, 0, afdEA)
		}, nil)
	})
	// A TCP connection made with AFD ioctls only (no Winsock) to a listener of the
	// test. The ioctl codes and buffer layouts are those of
	// https://leftarcode.com/posts/afd-reverse-engineering-part2/ (they match
	// diversenok's NtDoc/x86matthew's NTSockets, which targets real Windows):
	//   IOCTL_AFD_BIND    0x12003: {u32 flags; SOCKADDR_IN (16 bytes)} = 0x14 bytes, output buffer 0x10 bytes
	//   IOCTL_AFD_CONNECT 0x12007: {u64 SanActive, RootEndpoint, ConnectEndpoint; SOCKADDR_IN} = 0x28 bytes
	t.Run("afd_connect", func(t *testing.T) {
		const ioctlAfdBind, ioctlAfdConnect = 0x12003, 0x12007
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer ln.Close()
		port := uint16(ln.Addr().(*net.TCPAddr).Port)
		as := mm.as.(*addressSpace)
		ev, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			t.Fatalf("CreateEvent: %v", err)
		}
		defer windows.CloseHandle(ev)
		var gev windows.Handle // the event in the stub process
		if err := windows.DuplicateHandle(windows.CurrentProcess(), ev, windows.Handle(as.h), &gev, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
			t.Fatalf("DuplicateHandle(event into the stub): %v", err)
		}
		ioctl, wait := ntFn(t, "NtDeviceIoControlFile"), ntFn(t, "NtWaitForSingleObject")
		// ioc runs one ioctl on the endpoint in the slot; on STATUS_PENDING it waits
		// up to 3 s on the event and returns the final status of the IO_STATUS_BLOCK.
		ioc := func(slot int, code uint32, in []byte, outLen int) uint32 {
			inOff := g.alloc(len(in))
			copy(g.data[inOff:], in)
			var out uint64
			if outLen > 0 {
				out = gaddr(g.alloc(outLen))
			}
			iosb := g.alloc(16)
			st := g.call(ioctl, g.get64(slot), uint64(gev), 0, 0, gaddr(iosb), uint64(code), gaddr(inOff), uint64(len(in)), out, uint64(outLen))
			if st == 0x103 {
				to := g.alloc(8)
				g.put64(to, ^uint64(30_000_000)+1) // -3 s, relative
				g.call(wait, uint64(gev), 0, gaddr(to))
				st = uint32(g.get64(iosb))
			}
			return st
		}
		accepted := false
		g.probe(t, "afd_connect", false, func() (uint32, int) {
			st, slot := createFile(`\Device\Afd\Endpoint`, genericRead|genericWrite|synchronize, fileOpenIf, syncNonAlert, afdEA)
			if st != 0 {
				return st, 0
			}
			bind := make([]byte, 20) // flags 0 (AFD_NORMALADDRUSE), AF_INET, port 0, 0.0.0.0
			binary.LittleEndian.PutUint16(bind[4:], 2)
			if st = ioc(slot, ioctlAfdBind, bind, 0x10); st != 0 {
				return st, slot
			}
			conn := make([]byte, 40)
			binary.LittleEndian.PutUint16(conn[24:], 2)
			binary.BigEndian.PutUint16(conn[26:], port)
			copy(conn[28:], []byte{127, 0, 0, 1})
			return ioc(slot, ioctlAfdConnect, conn, 0), slot
		}, func() string {
			ln.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
			c, err := ln.Accept()
			if err != nil {
				return "no connection"
			}
			c.Close()
			accepted = true
			return "accepted"
		})
		// A restricted token does not keep a process off the network (AFD does
		// its own access check): known open under lockdown (ADR 0040), asserted
		// only for the probe's validation run.
		if expectOpen() && !accepted {
			t.Errorf("afd_connect accepted = %v, want true", accepted)
		}
		if lpac && accepted {
			t.Errorf("afd_connect: the LPAC stub connected")
		}
	})
	t.Run("pipe", func(t *testing.T) {
		u, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			t.Fatal(err)
		}
		// The security descriptor of runsc's pipe-forward pipe (runsc/winrunsc/pipeforward_windows.go).
		sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(D;;GA;;;NU)(A;;GA;;;%s)", u.User.Sid.String()))
		if err != nil {
			t.Fatal(err)
		}
		sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		name := fmt.Sprintf("gvisor-escape-%d-%d", os.Getpid(), time.Now().UnixNano())
		srv, err := windows.CreateNamedPipe(windows.StringToUTF16Ptr(`\\.\pipe\`+name), windows.PIPE_ACCESS_DUPLEX,
			windows.PIPE_TYPE_BYTE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, sa)
		if err != nil {
			t.Fatalf("CreateNamedPipe: %v", err)
		}
		defer windows.CloseHandle(srv)
		g.probe(t, "pipe", true, func() (uint32, int) {
			return createFile(`\??\pipe\`+name, genericRead|genericWrite|synchronize, fileOpen, syncNonAlert, nil)
		}, nil)
	})
}

// TestStubACProbe: why do AppContainer stubs fail to start (0xC0000269)? Log
// only, one row per way of creating a process under the variant's attributes.
func TestStubACProbe(t *testing.T) {
	h := newHarness(t)
	sb := h.p.sandbox
	if !sb.variant.isAC() {
		t.Skip("WINSTUB_SANDBOX is not appcontainer or lpac")
	}
	if err := sb.init(h.p.stubPath); err != nil {
		t.Fatalf("sandbox init: %v", err)
	}
	const (
		createSuspended = 0x4
		createNoWindow  = 0x08000000
		debugOnlyThis   = 0x2
	)
	sys := sb.sys32()
	base := sb.stubOpts(h.p.stubPath)
	base.cmdline = `"` + h.p.stubPath + `"` // the fixed-base image: rows b-d
	row := func(name string, o spawnOpts, kill bool) {
		p, err := sb.spawn(o)
		res, code := "ok", uint32(0)
		if err != nil {
			res = err.Error()
		} else {
			defer windows.CloseHandle(p.Process)
			defer windows.CloseHandle(p.Thread)
			if !kill {
				ev, _ := windows.WaitForSingleObject(p.Process, 10000)
				if ev == uint32(windows.WAIT_TIMEOUT) {
					res = "timeout after 10 s"
					windows.TerminateProcess(p.Process, 1)
				}
			}
			code = exitCodeOf(uintptr(p.Process))
			if kill {
				windows.TerminateProcess(p.Process, 1)
			}
		}
		t.Logf("ACPROBE row=%s err=%s exit=%#x", name, res, code)
	}
	cmd := spawnOpts{cmdline: filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe") + ` /c exit 7`, cwd: sys, flags: createNoWindow,
		mitigations: sb.mitigations, ac: true, lpac: sb.variant == sbLPAC}
	row("a", cmd, false)
	b := base
	b.flags = createSuspended | createNoWindow
	b.token = 0
	row("b", b, true)
	// The lockdown primary token plus the AppContainer attributes.
	ld := &sandbox{variant: sbLockdownNoImp}
	if err := ld.buildLockdown(); err != nil {
		t.Logf("ACPROBE row=c err=building the lockdown token: %v exit=0x0", err)
	} else {
		defer ld.close()
		c := base
		c.token = ld.primary
		row("c", c, true)
	}
	d := base
	d.cwd = nil
	row("d", d, true)
	// The stub image itself: (e) at the usual executable base, (f) relocatable
	// (its code has no absolute references into the image, so no relocations).
	img := func(name string, edit func([]byte)) {
		b := stubImage()
		edit(b)
		path := filepath.Join(filepath.Dir(h.p.stubPath), fmt.Sprintf("acprobe-%s-%d.exe", name, os.Getpid()))
		if err := os.WriteFile(path, b, 0o755); err != nil {
			t.Logf("ACPROBE row=%s err=write: %v exit=0x0", name, err)
			return
		}
		defer os.Remove(path)
		if err := grantRX(path, sb.acSid); err != nil {
			t.Logf("ACPROBE row=%s err=grant: %v exit=0x0", name, err)
			return
		}
		o := base
		o.cmdline = `"` + path + `"`
		row(name, o, true)
	}
	img("e", func(b []byte) { binary.LittleEndian.PutUint64(b[0x58+24:], 0x140000000) })
	img("f", func(b []byte) { relocatableStub(b) })
}

// ---- token and handles, seen from the Sentry ----

func tokenInfo(t *testing.T, tok windows.Token, class uint32) []byte {
	t.Helper()
	b := make([]byte, 1024)
	var n uint32
	if err := windows.GetTokenInformation(tok, class, &b[0], uint32(len(b)), &n); err != nil {
		t.Fatalf("GetTokenInformation(%d): %v", class, err)
	}
	return b[:n]
}

func TestStubToken(t *testing.T) {
	h := newHarness(t)
	as := h.newMM().as.(*addressSpace)
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.Handle(as.h), windows.TOKEN_QUERY, &tok); err != nil {
		t.Fatalf("OpenProcessToken(stub): %v", err)
	}
	defer tok.Close()
	// TOKEN_MANDATORY_LABEL: a SID_AND_ATTRIBUTES whose Sid points into the same buffer.
	il := tokenInfo(t, tok, windows.TokenIntegrityLevel)
	sid := (*windows.SID)(*(*unsafe.Pointer)(unsafe.Pointer(&il[0])))
	rid := sid.SubAuthority(uint32(sid.SubAuthorityCount()) - 1)
	restricted, err := tok.IsRestricted()
	if err != nil {
		t.Fatalf("IsRestricted: %v", err)
	}
	ac := binary.LittleEndian.Uint32(tokenInfo(t, tok, tokenIsAppContainer))
	privs := binary.LittleEndian.Uint32(tokenInfo(t, tok, windows.TokenPrivileges))

	// GetProcessMitigationPolicy: PROCESS_MITIGATION_POLICY values from winnt.h.
	const processSystemCallDisablePolicy, processChildProcessPolicy = 4, 13 // PROCESS_MITIGATION_POLICY (winnt.h)
	policy := func(p uintptr) uint32 {
		var flags uint32
		r, _, _ := k32.NewProc("GetProcessMitigationPolicy").Call(as.h, p, uintptr(unsafe.Pointer(&flags)), 4)
		if r == 0 {
			return 0xFFFFFFFF
		}
		return flags & 1
	}
	inJob := func(job uintptr) int {
		var r int32
		k32.NewProc("IsProcessInJob").Call(as.h, job, uintptr(unsafe.Pointer(&r)))
		if r != 0 {
			return 1
		}
		return 0
	}
	jobOurs := 0
	if h.p.sandbox.jobH != 0 {
		jobOurs = inJob(uintptr(h.p.sandbox.jobH))
	}
	t.Logf("TOKEN variant=%s il=%#x restricted=%v appcontainer=%d privs=%d win32k_off=%d child_restricted=%d job_ours=%d job_any=%d",
		h.p.sandbox.variant, rid, restricted, ac, privs, policy(processSystemCallDisablePolicy), policy(processChildProcessPolicy), jobOurs, inJob(0))
	if expectOpen() {
		return
	}
	if rid > 0x1000 {
		t.Errorf("integrity level %#x is above low", rid)
	}
	if !restricted && ac == 0 {
		t.Errorf("the stub token is neither restricted nor an AppContainer token")
	}
}

type handleEntry struct {
	value, count, pointers uintptr
	access, typeIdx, attrs uint32
	_                      uint32
}

func ntQueryObject(h windows.Handle, class uint32) (string, error) {
	buf := make([]byte, 4096)
	var n uint32
	r, _, _ := ntd.NewProc("NtQueryObject").Call(uintptr(h), uintptr(class), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&n)))
	if int32(r) < 0 {
		return "", fmt.Errorf("NtQueryObject: %#x", uint32(r))
	}
	// Both classes start with a UNICODE_STRING (Length, MaximumLength, Buffer).
	l := int(binary.LittleEndian.Uint16(buf))
	p := *(*unsafe.Pointer)(unsafe.Pointer(&buf[8]))
	if l == 0 || p == nil {
		return "", nil
	}
	return windows.UTF16ToString(unsafe.Slice((*uint16)(p), l/2)), nil
}

func TestStubHandles(t *testing.T) {
	h := newHarness(t)
	as := h.newMM().as.(*addressSpace)
	const processHandleInformation = 51
	var buf []byte
	size := uint32(4096)
	for {
		buf = make([]byte, size)
		var n uint32
		err := windows.NtQueryInformationProcess(windows.Handle(as.h), processHandleInformation, unsafe.Pointer(&buf[0]), size, &n)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.STATUS_INFO_LENGTH_MISMATCH) || size > 1<<24 {
			t.Fatalf("NtQueryInformationProcess(ProcessHandleInformation): %v", err)
		}
		size *= 2
	}
	count := int(binary.LittleEndian.Uint64(buf))
	entries := unsafe.Slice((*handleEntry)(unsafe.Pointer(&buf[16])), count)

	sysRoot := os.Getenv("SystemRoot")
	dev, err := windows.UTF16PtrFromString(sysRoot[:2])
	var ntRoot string
	if err == nil {
		d := make([]uint16, 512)
		if n, e := windows.QueryDosDevice(dev, &d[0], uint32(len(d))); e == nil && n > 0 {
			ntRoot = windows.UTF16ToString(d) + sysRoot[2:]
		}
	}
	self := windows.CurrentProcess()
	for _, e := range entries {
		var dup windows.Handle
		if err := windows.DuplicateHandle(windows.Handle(as.h), windows.Handle(e.value), self, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
			t.Logf("HANDLE value=%#x access=%#x: not duplicated: %v", e.value, e.access, err)
			continue
		}
		typ, err := ntQueryObject(dup, 2)
		if err != nil {
			typ = err.Error()
		}
		name := ""
		if typ == "File" || typ == "Key" || typ == "Directory" {
			type res struct {
				s string
				e error
			}
			ch := make(chan res, 1)
			go func() { s, e := ntQueryObject(dup, 1); ch <- res{s, e} }()
			select {
			case r := <-ch:
				name = r.s
				if r.e != nil {
					name = r.e.Error()
				}
				windows.CloseHandle(dup)
			case <-time.After(2 * time.Second):
				name = "(name query timed out)" // the handle stays open: the query may still be running
			}
		} else {
			windows.CloseHandle(dup)
		}
		t.Logf("HANDLE type=%s access=%#x name=%s", typ, e.access, name)
		if expectOpen() {
			continue
		}
		switch typ {
		case "Process", "Thread", "Token", "Section":
			t.Errorf("the stub holds a %s handle (access %#x)", typ, e.access)
		case "File":
			if ntRoot == "" || !strings.HasPrefix(strings.ToLower(name), strings.ToLower(ntRoot)) {
				t.Errorf("the stub holds a File handle outside %%SystemRoot%%: %q", name)
			}
		}
	}
}
