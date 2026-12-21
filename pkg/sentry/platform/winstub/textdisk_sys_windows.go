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
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/cpu"
	"golang.org/x/sys/windows"
)

// The host side of the patched-text cache on disk (ADR 0067): the install key under
// DPAPI, the folder and its DACL, the paths of the host folders the engine mounts,
// and the inputs of the generation.

var dpapiEntropy = []byte("gvisor-windows patchcache key v1")

// dpapiProtect encrypts b for the current user (CryptProtectData, user scope).
func dpapiProtect(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("nothing to protect")
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	ent := windows.DataBlob{Size: uint32(len(dpapiEntropy)), Data: &dpapiEntropy[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, &ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return bytes.Clone(unsafe.Slice(out.Data, out.Size)), nil
}

func dpapiUnprotect(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("empty blob")
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	ent := windows.DataBlob{Size: uint32(len(dpapiEntropy)), Data: &dpapiEntropy[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, &ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return bytes.Clone(unsafe.Slice(out.Data, out.Size)), nil
}

func currentUserSID() (*windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return u.User.Sid, nil
}

// makeDir creates dir with a protected DACL (the current user and SYSTEM, full
// control, nothing inherited, inherited by what is created in it). A folder that
// exists is not changed: it is checked (checkDirACL).
func makeDir(dir string) error {
	sid, err := currentUserSID()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;" + sid.String() + ")")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	switch err := windows.CreateDirectory(p, &sa); {
	case err == nil:
		return nil
	case errors.Is(err, windows.ERROR_ALREADY_EXISTS):
		return checkDirACL(dir)
	default:
		return err
	}
}

// checkDirACL refuses a folder that someone else owns or that grants access to
// anyone but the current user, SYSTEM and the administrators.
func checkDirACL(dir string) error {
	user, err := currentUserSID()
	if err != nil {
		return err
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	ok := func(s *windows.SID) bool { return s.Equals(user) || s.Equals(system) || s.Equals(admins) }
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !ok(owner) {
		return fmt.Errorf("the folder %s is owned by someone else", dir)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("the folder %s has no access list", dir)
	}
	for i := 0; i < int(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if !ok((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
				return fmt.Errorf("the folder %s grants access to %s", dir, (*windows.SID)(unsafe.Pointer(&ace.SidStart)))
			}
		default:
			return fmt.Errorf("the folder %s has an access entry of type %d", dir, ace.Header.AceType)
		}
	}
	return nil
}

// freeSpace returns the bytes available to the user on the volume of dir.
func freeSpace(dir string) (uint64, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var free, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(p, &free, &total, &totalFree); err != nil {
		return 0, err
	}
	return free, nil
}

// resolvePath returns p absolute, with the links of its existing part resolved, in
// lower case (Windows compares paths without case).
func resolvePath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	cur, rest := abs, ""
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			cur = filepath.Join(r, rest)
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("cannot resolve %s", p)
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
	cur = strings.TrimPrefix(cur, `\\?\`)
	return strings.ToLower(filepath.Clean(cur)), nil
}

// pathWithin reports whether the resolved path inner is outer or below it.
func pathWithin(inner, outer string) bool {
	outer = strings.TrimRight(outer, `\`)
	return inner == outer || strings.HasPrefix(inner, outer+`\`)
}

// The host folders the engine mounts (runsc tells, NoteHostFolder): containers reach
// them, so the cache may not lie inside one (ADR 0067).
var hostFolders struct {
	sync.Mutex
	paths   []string // resolved
	reserve uint64   // the largest reserve= of them (ADR 0044)
}

// NoteHostFolder tells the platform that the engine mounts the host folder path, with
// the space reserve of the mount (0: none). A text cache on disk inside it is turned
// off, also one that is open already.
func NoteHostFolder(path string, reserve uint64) {
	r, err := resolvePath(path)
	if err != nil {
		r = "" // (fail closed below)
	}
	hostFolders.Lock()
	if r != "" && !slices.Contains(hostFolders.paths, r) {
		hostFolders.paths = append(hostFolders.paths, r)
	}
	hostFolders.reserve = max(hostFolders.reserve, reserve)
	hostFolders.Unlock()
	diskCaches.Lock()
	open := slices.Clone(diskCaches.l)
	diskCaches.Unlock()
	for _, d := range open {
		if r == "" || pathWithin(d.resolved, r) {
			d.disable("the folder lies inside the host folder " + path)
		}
	}
}

// insideHostFolder reports whether the resolved path lies inside a host folder noted so far.
func insideHostFolder(resolved string) (string, bool) {
	hostFolders.Lock()
	defer hostFolders.Unlock()
	for _, h := range hostFolders.paths {
		if pathWithin(resolved, h) {
			return h, true
		}
	}
	return "", false
}

func hostReserve() uint64 {
	hostFolders.Lock()
	defer hostFolders.Unlock()
	return hostFolders.reserve
}

var (
	buildIDOnce sync.Once
	buildID     string
)

// goBuildID returns the Go build ID of this executable: the linker puts it, in a note
// of the form \xff Go build ID: "..." \n \xff, in the first 32 KiB of the file (what
// `go tool buildid` reads). debug.ReadBuildInfo does not have it.
func goBuildID() string {
	buildIDOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil {
			return
		}
		f, err := os.Open(exe)
		if err != nil {
			return
		}
		defer f.Close()
		buf := make([]byte, 32<<10)
		n, _ := io.ReadFull(f, buf)
		buildID = parseBuildID(buf[:n])
	})
	return buildID
}

func parseBuildID(b []byte) string {
	const prefix = "\xff Go build ID: \""
	i := bytes.Index(b, []byte(prefix))
	if i < 0 {
		return ""
	}
	b = b[i+len(prefix):]
	j := bytes.IndexByte(b, '"')
	if j < 0 {
		return ""
	}
	return string(b[:j])
}

// cpuFlags lists the feature flags of golang.org/x/sys/cpu (X86), as name=0|1.
func cpuFlags() []string {
	v := reflect.ValueOf(cpu.X86)
	t := v.Type()
	var out []string
	for i := 0; i < t.NumField(); i++ {
		if f := t.Field(i); f.IsExported() && f.Type.Kind() == reflect.Bool {
			b := 0
			if v.Field(i).Bool() {
				b = 1
			}
			out = append(out, fmt.Sprintf("%s=%d", f.Name, b))
		}
	}
	slices.Sort(out)
	return out
}

// envForGeneration returns the WINSTUB_* and GVISOR_* variables, sorted, without the
// two that name the cache itself (they do not change what a patch is).
func envForGeneration() []string {
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		u := strings.ToUpper(k)
		if (strings.HasPrefix(u, "WINSTUB_") || strings.HasPrefix(u, "GVISOR_")) &&
			u != "WINSTUB_TEXTCACHE_DIR" && u != "WINSTUB_TEXTCACHE_DISK_MB" {
			out = append(out, u+kv[len(k):])
		}
	}
	slices.Sort(out)
	return out
}

// generation is the validity domain of the entries of a folder (ADR 0067): what the
// in-memory cache takes as constant over a process. ok is false if the build has no
// Go build ID (an update could then keep old entries): the cache is off.
func (p *Platform) generation() (g [32]byte, ok bool) {
	id := goBuildID()
	if id == "" {
		return g, false
	}
	v := windows.RtlGetVersion()
	var b strings.Builder
	fmt.Fprintf(&b, "gvisor-windows patchcache generation v2\nbuild-id=%s\n", id)
	fmt.Fprintf(&b, "windows=%d.%d.%d\n", v.MajorVersion, v.MinorVersion, v.BuildNumber)
	// Not the ntdll entry points (they move per boot): only the thread pages hold them,
	// written per process (process_windows.go slot); no patch or veneer does.
	fmt.Fprintf(&b, "platform=fsRewrite:%v fsVeneers:%v fpSize:%d xmask:%#x preRepair:%v tripwire:%v sandbox:%v\n",
		p.fsRewrite, p.fsVeneers, p.fpSize, p.xmask, p.preRepair, p.tripwire, p.sandbox.variant)
	fmt.Fprintf(&b, "cpu=%s\n", strings.Join(cpuFlags(), ","))
	for _, e := range envForGeneration() {
		fmt.Fprintf(&b, "env %s\n", e)
	}
	return sha256.Sum256([]byte(b.String())), true
}
