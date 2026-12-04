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
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Stub sandbox variants. A guest runs natively in its stub process and can call
// ntdll directly, so the stub's token decides what the guest can reach. The
// variants are experiments selected by WINSTUB_SANDBOX (default off), to learn
// which configurations the stub survives on CI runners; see
// sandbox_windows_test.go for what each is checked against.
type sandboxVariant int

const (
	sbOff           sandboxVariant = iota // the user's token
	sbLow                                 // restricted token (no privileges, Administrators deny-only), low integrity
	sbLockdown                            // Chromium USER_LOCKDOWN: NULL restricting SID, impersonation token during start-up
	sbLockdownNoImp                       // lockdown without the start-up impersonation token
	sbAppContainer                        // AppContainer "gvisor-windows.stub"
	sbLPAC                                // AppContainer without ALL APPLICATION PACKAGES
	sbLowbox                              // LPAC token made by the engine, on the reserved creation (lowbox_windows.go)
)

var sandboxNames = []string{"off", "low", "lockdown", "lockdown-noimp", "appcontainer", "lpac", "lowbox"}

// stubReloc runs a relocatable copy of the stub image under any variant
// (WINSTUB_STUB_RELOC=1): the control for the AppContainer variants, which need it.
var stubReloc = os.Getenv("WINSTUB_STUB_RELOC") == "1"

// noStartCheck lets a stub start with the kernel's placements inside the guest
// range (WINSTUB_START_CHECK=0): only to time results 3m's AppContainer start.
var noStartCheck = os.Getenv("WINSTUB_START_CHECK") == "0"

// stubASLR leaves ASLR on for a relocatable stub (WINSTUB_STUB_ASLR=1): to time it.
var stubASLR = os.Getenv("WINSTUB_STUB_ASLR") == "1"

func (v sandboxVariant) String() string { return sandboxNames[v] }

func (v sandboxVariant) isLockdown() bool { return v == sbLockdown || v == sbLockdownNoImp }
func (v sandboxVariant) isAC() bool       { return v == sbAppContainer || v == sbLPAC }

const (
	acName = "gvisor-windows.stub"

	// winnt.h
	disableMaxPrivilege = 0x1 // DISABLE_MAX_PRIVILEGE
	tokenIsAppContainer = 29  // TOKEN_INFORMATION_CLASS TokenIsAppContainer

	// winbase.h, UpdateProcThreadAttribute documentation
	procThreadAttrSecurityCaps  = 0x00020009 // PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
	procThreadAttrChildProcess  = 0x0002000E // PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY
	procThreadAttrAllAppPackage = 0x0002000F // PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY
	// winbase.h: PROCESS_CREATION_CHILD_PROCESS_RESTRICTED, ..._ALL_APPLICATION_PACKAGES_OPT_OUT
	childProcessRestricted = 0x01
	allAppPackagesOptOut   = 0x01
	// winbase.h: PROCESS_CREATION_MITIGATION_POLICY_*_ALWAYS_ON
	mitWin32kDisable      = uint64(1) << 28
	mitExtensionDisable   = uint64(1) << 32
	mitFontDisable        = uint64(1) << 48
	mitImageNoRemote      = uint64(1) << 52
	mitImageNoLowLabel    = uint64(1) << 56
	mitImagePreferSys32   = uint64(1) << 60
	mitigationsAll        = mitWin32kDisable | mitExtensionDisable | mitFontDisable | mitImageNoRemote | mitImageNoLowLabel | mitImagePreferSys32
	// A relocatable image turns on bottom-up and high-entropy ASLR, which puts the
	// PEB, TEB and stack anywhere in the guest range (results 3v); off, they land
	// where the fixed-base stub's do. (*_ALWAYS_OFF)
	mitASLROff = uint64(2)<<16 | uint64(2)<<20
	// FORCE_RELOCATE_IMAGES_ALWAYS_OFF: does a low-box token still force the
	// fixed-base stub to move (results 3v)?
	mitForceRelocOff = uint64(2) << 8
	extendedStartupInfo   = 0x00080000 // EXTENDED_STARTUPINFO_PRESENT (winbase.h)
	hrErrorAlreadyExists  = 0x800700B7 // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)
	uiLimitAll            = windows.JOB_OBJECT_UILIMIT_DESKTOP | windows.JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | windows.JOB_OBJECT_UILIMIT_EXITWINDOWS | windows.JOB_OBJECT_UILIMIT_GLOBALATOMS | windows.JOB_OBJECT_UILIMIT_HANDLES | windows.JOB_OBJECT_UILIMIT_READCLIPBOARD | windows.JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS | windows.JOB_OBJECT_UILIMIT_WRITECLIPBOARD
	stubCreationFlagsBase = 0x4 | 0x2 | 0x08000000 // CREATE_SUSPENDED | DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW
)

var (
	advapi32 = windows.NewLazySystemDLL("advapi32.dll")
	userenv  = windows.NewLazySystemDLL("userenv.dll")

	pCreateRestrictedToken = advapi32.NewProc("CreateRestrictedToken")
	pCreateACProfile       = userenv.NewProc("CreateAppContainerProfile")
	pDeriveACSid           = userenv.NewProc("DeriveAppContainerSidFromAppContainerName")
)

// securityCapabilities is SECURITY_CAPABILITIES (winnt.h).
type securityCapabilities struct {
	AppContainerSid *windows.SID
	Capabilities    *windows.SIDAndAttributes
	CapabilityCount uint32
	Reserved        uint32
}

// stubProc is a created stub: handles of the process and its main thread.
type stubProc struct {
	Process, Thread     uintptr
	ProcessId, ThreadId uint32
}

// sandbox holds the per-Platform state of the selected variant: tokens, the
// AppContainer SID and the job, built on first use.
type sandbox struct {
	variant     sandboxVariant
	mitigations bool
	job         bool

	once    sync.Once
	initErr error
	primary windows.Token // lockdown, low
	imp     windows.Token // lockdown: impersonation token for the start-up
	acSid   *windows.SID
	acStub  string // the relocatable stub image (AppContainer variants, stubReloc)
	jobH    windows.Handle

	// lowbox
	lb                lowboxOpts
	lbBase, lbImpBase windows.Token // the tokens the low-box tokens are made from
	lbEngine          *lowboxSet    // the engine's package SID (WINSTUB_LOWBOX_SID=engine)
	logged  atomic.Bool // the first stub's creation was logged
	ilWarn  atomic.Bool
}

func parseSandbox() (*sandbox, error) {
	// Default: lockdown with mitigations and job (ADR 0040). WINSTUB_SANDBOX=off
	// is the old start (the user's token, no attributes, no job) unless the
	// mitigations or the job are asked for with =1.
	name := os.Getenv("WINSTUB_SANDBOX")
	if name == "" {
		name = "lockdown"
	}
	on := func(env string) bool {
		if v := os.Getenv(env); v != "" {
			return v == "1"
		}
		return name != "off"
	}
	sb := &sandbox{mitigations: on("WINSTUB_SANDBOX_MITIGATIONS"), job: on("WINSTUB_SANDBOX_JOB")}
	found := false
	for i, n := range sandboxNames {
		if n == name {
			sb.variant, found = sandboxVariant(i), true
		}
	}
	if !found {
		return nil, fmt.Errorf("winstub: WINSTUB_SANDBOX=%q: want one of %v", name, sandboxNames)
	}
	if sb.variant == sbLowbox && !reserveCreate {
		return nil, fmt.Errorf("winstub: WINSTUB_SANDBOX=lowbox needs the reserved creation (WINSTUB_RESERVE_CREATE unset)")
	}
	if sb.variant.isAC() && reserveCreate {
		// NtCreateUserProcess has no AppContainer attribute (CreateProcess builds
		// the lowbox token itself).
		return nil, fmt.Errorf("winstub: WINSTUB_SANDBOX=%s needs WINSTUB_RESERVE_CREATE=0 (ADR 0035)", name)
	}
	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	log.Printf("winstub: sandbox %s mitigations=%d job=%d", sb.variant, b2i(sb.mitigations), b2i(sb.job))
	return sb, nil
}

// plain reports whether stubs are created exactly as before the sandbox existed.
func (sb *sandbox) plain() bool { return sb.variant == sbOff && !sb.mitigations && !sb.job && !stubReloc }

func (sb *sandbox) close() {
	if sb == nil {
		return
	}
	if sb.lbEngine != nil {
		sb.lbEngine.close()
	}
	for _, t := range []windows.Token{sb.primary, sb.imp, sb.lbBase, sb.lbImpBase} {
		if t != 0 {
			t.Close()
		}
	}
	if sb.jobH != 0 {
		windows.CloseHandle(sb.jobH)
	}
}

func mustSid(s string) *windows.SID {
	sid, err := windows.StringToSid(s)
	if err != nil {
		panic(err)
	}
	return sid
}

// setIL sets the integrity level of tok to the label SID sid.
func setIL(tok windows.Token, sid *windows.SID) error {
	tml := new(windows.Tokenmandatorylabel)
	tml.Label = windows.SIDAndAttributes{Sid: sid, Attributes: windows.SE_GROUP_INTEGRITY}
	err := windows.SetTokenInformation(tok, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(tml)), uint32(unsafe.Sizeof(*tml))+windows.GetLengthSid(sid))
	runtime.KeepAlive(tml)
	return err
}

// restrict is CreateRestrictedToken(base, DISABLE_MAX_PRIVILEGE, disable, restrict).
func restrict(base windows.Token, disable, restrictSids []windows.SIDAndAttributes) (windows.Token, error) {
	var dp, rp *windows.SIDAndAttributes
	if len(disable) > 0 {
		dp = &disable[0]
	}
	if len(restrictSids) > 0 {
		rp = &restrictSids[0]
	}
	var nt windows.Token
	r, _, e := pCreateRestrictedToken.Call(uintptr(base), disableMaxPrivilege, uintptr(len(disable)), uintptr(unsafe.Pointer(dp)),
		0, 0, uintptr(len(restrictSids)), uintptr(unsafe.Pointer(rp)), uintptr(unsafe.Pointer(&nt)))
	if r == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", e)
	}
	return nt, nil
}

func (sb *sandbox) init(stubPath string) error {
	sb.once.Do(func() {
		sb.initErr = sb.build(stubPath)
		if sb.initErr != nil {
			sb.initErr = fmt.Errorf("sandbox %s: %w", sb.variant, sb.initErr)
		}
	})
	return sb.initErr
}

func (sb *sandbox) build(stubPath string) error {
	if sb.job {
		j, err := windows.CreateJobObject(nil, nil)
		if err != nil {
			return fmt.Errorf("CreateJobObject: %w", err)
		}
		sb.jobH = j
		lim := new(windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION)
		lim.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
		if _, err := windows.SetInformationJobObject(j, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(lim)), uint32(unsafe.Sizeof(*lim))); err != nil {
			return fmt.Errorf("SetInformationJobObject(limits): %w", err)
		}
		ui := &windows.JOBOBJECT_BASIC_UI_RESTRICTIONS{UIRestrictionsClass: uiLimitAll}
		if _, err := windows.SetInformationJobObject(j, windows.JobObjectBasicUIRestrictions, uintptr(unsafe.Pointer(ui)), uint32(unsafe.Sizeof(*ui))); err != nil {
			return fmt.Errorf("SetInformationJobObject(ui): %w", err)
		}
		runtime.KeepAlive(lim)
		runtime.KeepAlive(ui)
	}
	// A low-box token makes the kernel relocate the image: a fixed-base stub
	// fails with {Illegal System DLL Relocation} (0xC0000269) on either creation.
	if sb.variant.isAC() || sb.variant == sbLowbox || stubReloc {
		if err := sb.writeReloc(); err != nil {
			return err
		}
	}
	switch {
	case sb.variant == sbLowbox:
		return sb.buildLowbox(stubPath)
	case sb.variant == sbLow:
		return sb.buildLow()
	case sb.variant.isLockdown():
		return sb.buildLockdown()
	case sb.variant.isAC():
		return sb.buildAC(stubPath)
	}
	return nil
}

func selfToken() (windows.Token, error) {
	var t windows.Token
	const access = windows.TOKEN_DUPLICATE | windows.TOKEN_QUERY | windows.TOKEN_ADJUST_DEFAULT | windows.TOKEN_ADJUST_PRIVILEGES | windows.TOKEN_ASSIGN_PRIMARY
	if err := windows.OpenProcessToken(windows.CurrentProcess(), access, &t); err != nil {
		return 0, fmt.Errorf("OpenProcessToken: %w", err)
	}
	return t, nil
}

func (sb *sandbox) buildLow() error {
	self, err := selfToken()
	if err != nil {
		return err
	}
	defer self.Close()
	// Administrators deny-only, if the token has it (CreateRestrictedToken
	// may refuse a SID the token lacks).
	var deny []windows.SIDAndAttributes
	admin := mustSid("S-1-5-32-544")
	if g, err := self.GetTokenGroups(); err == nil {
		for _, a := range g.AllGroups() {
			if windows.EqualSid(a.Sid, admin) {
				deny = append(deny, windows.SIDAndAttributes{Sid: admin})
			}
		}
	}
	tok, err := restrict(self, deny, nil)
	if err != nil {
		return err
	}
	if err := setIL(tok, mustSid("S-1-16-4096")); err != nil {
		tok.Close()
		return fmt.Errorf("SetTokenInformation(low IL): %w", err)
	}
	sb.primary = tok
	return nil
}

func (sb *sandbox) buildLockdown() error {
	self, err := selfToken()
	if err != nil {
		return err
	}
	defer self.Close()
	groups, err := self.GetTokenGroups()
	if err != nil {
		return fmt.Errorf("GetTokenGroups: %w", err)
	}
	user, err := self.GetTokenUser()
	if err != nil {
		return fmt.Errorf("GetTokenUser: %w", err)
	}
	var disable, same []windows.SIDAndAttributes
	same = append(same, windows.SIDAndAttributes{Sid: user.User.Sid})
	for _, a := range groups.AllGroups() {
		if a.Attributes&windows.SE_GROUP_INTEGRITY != 0 {
			continue
		}
		if a.Attributes&windows.SE_GROUP_LOGON_ID == windows.SE_GROUP_LOGON_ID {
			if a.Attributes&windows.SE_GROUP_ENABLED != 0 {
				same = append(same, windows.SIDAndAttributes{Sid: a.Sid})
			}
			continue
		}
		disable = append(disable, windows.SIDAndAttributes{Sid: a.Sid})
		if a.Attributes&windows.SE_GROUP_ENABLED != 0 {
			same = append(same, windows.SIDAndAttributes{Sid: a.Sid})
		}
	}
	same = append(same, windows.SIDAndAttributes{Sid: mustSid("S-1-5-12")}) // RESTRICTED
	low := mustSid("S-1-16-4096")

	prim, err := restrict(self, disable, []windows.SIDAndAttributes{{Sid: mustSid("S-1-0-0")}})
	if err != nil {
		return fmt.Errorf("lockdown token: %w", err)
	}
	if err := setIL(prim, low); err != nil {
		prim.Close()
		return fmt.Errorf("SetTokenInformation(low IL): %w", err)
	}
	sb.primary = prim
	if sb.variant == sbLockdownNoImp {
		return nil
	}
	same2, err := restrict(self, nil, same)
	if err != nil {
		return fmt.Errorf("restricted-same-access token: %w", err)
	}
	defer same2.Close()
	if err := setIL(same2, low); err != nil {
		return fmt.Errorf("SetTokenInformation(low IL, impersonation): %w", err)
	}
	var imp windows.Token
	if err := windows.DuplicateTokenEx(same2, windows.TOKEN_ALL_ACCESS, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &imp); err != nil {
		return fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	sb.imp = imp
	return nil
}

func (sb *sandbox) buildAC(stubPath string) error {
	name, _ := windows.UTF16PtrFromString(acName)
	var sid *windows.SID
	r, _, _ := pCreateACProfile.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)), 0, 0, uintptr(unsafe.Pointer(&sid)))
	if uint32(r) == hrErrorAlreadyExists {
		r, _, _ = pDeriveACSid.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&sid)))
	}
	if r != 0 {
		return fmt.Errorf("CreateAppContainerProfile: HRESULT %#x", uint32(r))
	}
	cp, err := sid.Copy()
	windows.FreeSid(sid)
	if err != nil {
		return err
	}
	sb.acSid = cp
	// The AppContainer may read and execute the stub image.
	t0 := qpc()
	defer func() { Trace("appcontainer: grants in %.3fms", float64(qpc()-t0)/1e6) }()
	if err := grantRX(sb.acStub, cp); err != nil {
		return err
	}
	return grantRX(stubPath, cp)
}

// writeReloc writes the relocatable copy of the stub. Windows refuses a
// fixed-base image in an AppContainer made by CreateProcess ({Illegal System
// DLL Relocation}, results 3m); a relocatable copy starts. ASLR then places the
// PEB, TEB and stack inside the guest range (results 3k) unless the reserved
// creation (ADR 0035) keeps them out.
// It is kept like the stub itself (stubFile): a standard user may not write
// next to a stub an administrator put in place.
func (sb *sandbox) writeReloc() error {
	p, err := stubFile(relocatableStub(stubImage()))
	if err != nil {
		return fmt.Errorf("relocatable stub: %w", err)
	}
	sb.acStub = p
	return nil
}

// imagePath is the stub image the variant runs.
func (sb *sandbox) imagePath(stubPath string) string {
	if sb.acStub != "" {
		return sb.acStub
	}
	return stubPath
}

// relocatableStub marks a stub image relocatable (its code has no absolute
// references into the image, so it needs no relocation entries).
func relocatableStub(b []byte) []byte {
	const fileHdr, optHdr = 0x44, 0x58                    // pe.Stub's layout
	binary.LittleEndian.PutUint16(b[fileHdr+18:], 0x0022) // executable, large address aware; relocations not stripped
	dc := binary.LittleEndian.Uint16(b[optHdr+70:])
	binary.LittleEndian.PutUint16(b[optHdr+70:], dc|0x0040|0x0020) // DYNAMIC_BASE | HIGH_ENTROPY_VA (winnt.h)
	return b
}

// grantRX adds an ACE granting sid read and execute on the file at path.
func grantRX(path string, cp *windows.SID) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("GetNamedSecurityInfo(%s): %w", path, err)
	}
	old, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("DACL: %w", err)
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(cp)
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_READ | windows.GENERIC_EXECUTE,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(cp),
		},
	}}, old)
	if err != nil {
		return fmt.Errorf("SetEntriesInAcl: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		return fmt.Errorf("SetNamedSecurityInfo(%s): %w", path, err)
	}
	return nil
}

// exitCodeOf is the exit code of the process h (0x103, STILL_ACTIVE: running).
func exitCodeOf(h uintptr) uint32 {
	var c uint32
	if err := windows.GetExitCodeProcess(windows.Handle(h), &c); err != nil {
		return 0xFFFFFFFF
	}
	return c
}

// spawnOpts is one CreateProcess call under the variant's attributes.
type spawnOpts struct {
	cmdline string
	cwd     *uint16
	flags   uint32        // without extendedStartupInfo
	token   windows.Token // 0: CreateProcess
	// The attributes the variant sets (see create).
	mitigations, ac, lpac bool
	aslrOff               bool // the relocatable image
}

// mitigationValue is the mitigation policy for a stub (0: no attribute).
func mitigationValue(mitigations, aslrOff bool) uint64 {
	var m uint64
	if mitigations {
		m = mitigationsAll
	}
	if aslrOff {
		m |= mitASLROff
	}
	return m
}

// spawn is CreateProcess[AsUser] with the attribute list o asks for.
func (sb *sandbox) spawn(o spawnOpts) (windows.ProcessInformation, error) {
	var p windows.ProcessInformation
	cl, _ := windows.UTF16PtrFromString(o.cmdline)
	flags := o.flags
	// Attribute values must stay alive until CreateProcess returns.
	var (
		mit    = mitigationValue(o.mitigations, o.aslrOff)
		child  = uint32(childProcessRestricted)
		optOut = uint32(allAppPackagesOptOut)
		caps   = securityCapabilities{AppContainerSid: sb.acSid}
		n      uint32
	)
	if mit != 0 {
		n++
	}
	if o.mitigations {
		n++
	}
	if o.ac {
		n++
	}
	if o.lpac {
		n++
	}
	var siex windows.StartupInfoEx
	siex.Cb = uint32(unsafe.Sizeof(siex))
	if n > 0 {
		al, err := windows.NewProcThreadAttributeList(n)
		if err != nil {
			return p, fmt.Errorf("NewProcThreadAttributeList: %w", err)
		}
		defer al.Delete()
		upd := func(attr uintptr, v unsafe.Pointer, size uintptr) error {
			if err := al.Update(attr, v, size); err != nil {
				return fmt.Errorf("UpdateProcThreadAttribute(%#x): %w", attr, err)
			}
			return nil
		}
		if mit != 0 {
			if err := upd(windows.PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, unsafe.Pointer(&mit), unsafe.Sizeof(mit)); err != nil {
				return p, err
			}
		}
		if o.mitigations {
			if err := upd(procThreadAttrChildProcess, unsafe.Pointer(&child), unsafe.Sizeof(child)); err != nil {
				return p, err
			}
		}
		if o.ac {
			if err := upd(procThreadAttrSecurityCaps, unsafe.Pointer(&caps), unsafe.Sizeof(caps)); err != nil {
				return p, err
			}
		}
		if o.lpac {
			if err := upd(procThreadAttrAllAppPackage, unsafe.Pointer(&optOut), unsafe.Sizeof(optOut)); err != nil {
				return p, err
			}
		}
		siex.ProcThreadAttributeList = al.List()
		flags |= extendedStartupInfo
	}
	var err error
	if o.token != 0 {
		err = windows.CreateProcessAsUser(o.token, nil, cl, nil, nil, false, flags, nil, o.cwd, &siex.StartupInfo, &p)
	} else {
		err = windows.CreateProcess(nil, cl, nil, nil, false, flags, nil, o.cwd, &siex.StartupInfo, &p)
	}
	runtime.KeepAlive(&mit)
	runtime.KeepAlive(&child)
	runtime.KeepAlive(&optOut)
	runtime.KeepAlive(&caps)
	return p, err
}

// stubOpts is how the variant starts the stub image.
func (sb *sandbox) stubOpts(stubPath string) spawnOpts {
	return spawnOpts{cmdline: `"` + sb.imagePath(stubPath) + `"`, cwd: sb.sys32(), flags: stubCreationFlagsBase, token: sb.primary,
		mitigations: sb.mitigations, ac: sb.variant.isAC(), lpac: sb.variant == sbLPAC, aslrOff: stubReloc && !stubASLR}
}

// sys32 is the stub's working directory (nil if the variant keeps the caller's).
func (sb *sandbox) sys32() *uint16 {
	if sb.variant == sbOff {
		return nil
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		sys = filepath.Join(os.Getenv("SystemRoot"), "System32")
	}
	cwd, _ := windows.UTF16PtrFromString(sys)
	return cwd
}

// spawnReserved is spawn for the reserved creation (ADR 0035): the same inputs
// as PS attributes of NtCreateUserProcess (ADR 0040), the job included, so the
// stub is in it from the start. The CreateProcess AppContainer variants do not
// get here (parseSandbox); lowbox passes its token and LPAC.
func (sb *sandbox) spawnReserved(stubPath string, primary windows.Token, lpac bool) (stubProc, error) {
	var (
		mit    = mitigationValue(sb.mitigations, sb.acStub != "" && !stubASLR)
		child  = uint32(childProcessRestricted)
		optOut = uint32(allAppPackagesOptOut)
		jobs   = [1]windows.Handle{sb.jobH}
		extra  []psAttribute
	)
	if primary != 0 {
		extra = append(extra, psAttribute{attribute: psAttrToken, size: unsafe.Sizeof(primary), value: uintptr(primary)})
	}
	if lpac {
		extra = append(extra, psAttribute{attribute: psAttrAllAppPackages, size: unsafe.Sizeof(optOut), value: uintptr(unsafe.Pointer(&optOut))})
	}
	if mit != 0 {
		extra = append(extra, psAttribute{attribute: psAttrMitigationOptions, size: unsafe.Sizeof(mit), value: uintptr(unsafe.Pointer(&mit))})
	}
	if sb.mitigations {
		extra = append(extra, psAttribute{attribute: psAttrChildProcessPolicy, size: unsafe.Sizeof(child), value: uintptr(unsafe.Pointer(&child))})
	}
	if sb.job {
		extra = append(extra, psAttribute{attribute: psAttrJobList, size: unsafe.Sizeof(jobs), value: uintptr(unsafe.Pointer(&jobs[0]))})
	}
	cwd := ""
	if c := sb.sys32(); c != nil {
		cwd = windows.UTF16PtrToString(c)
	}
	pi, err := createStubReserved(sb.imagePath(stubPath), cwd, extra)
	runtime.KeepAlive(&mit)
	runtime.KeepAlive(&child)
	runtime.KeepAlive(&optOut)
	runtime.KeepAlive(&jobs)
	return pi, err
}

// create starts a stub process suspended under the debugger (the caller's
// thread), as the variant prescribes: by NtCreateUserProcess with the guest
// range reserved (ADR 0035, the default) or by CreateProcess
// (WINSTUB_RESERVE_CREATE=0).
func (sb *sandbox) create(stubPath string) (pi stubProc, err error) {
	if sb.plain() && reserveCreate {
		return createStubReserved(stubPath, "", nil)
	}
	cl, _ := windows.UTF16PtrFromString(`"` + stubPath + `"`)
	if sb.plain() {
		var si windows.StartupInfo
		si.Cb = uint32(unsafe.Sizeof(si))
		var p windows.ProcessInformation
		if err := windows.CreateProcess(nil, cl, nil, nil, false, stubCreationFlagsBase, nil, nil, &si, &p); err != nil {
			return pi, fmt.Errorf("CreateProcess: %w", err)
		}
		return stubProc{uintptr(p.Process), uintptr(p.Thread), p.ProcessId, p.ThreadId}, nil
	}
	fail := func(e error) (stubProc, error) {
		return stubProc{}, fmt.Errorf("CreateProcess[sandbox %s]: %w", sb.variant, e)
	}
	t0 := qpc()
	if err := sb.init(stubPath); err != nil {
		return fail(err)
	}
	t1 := qpc()
	primary, imp := sb.primary, sb.imp
	if sb.variant == sbLowbox {
		l, own, err := sb.lowboxFor()
		if err != nil {
			return fail(err)
		}
		if own {
			defer l.close() // the process and its thread hold their tokens
		}
		primary, imp = l.primary, l.imp
	}
	t2 := qpc()
	if reserveCreate {
		pi, err = sb.spawnReserved(stubPath, primary, sb.variant == sbLowbox)
	} else {
		var p windows.ProcessInformation
		p, err = sb.spawn(sb.stubOpts(stubPath))
		pi = stubProc{uintptr(p.Process), uintptr(p.Thread), p.ProcessId, p.ThreadId}
	}
	if err != nil {
		return fail(err)
	}
	Trace("sandbox %s: init %.3fms, tokens %.3fms, creation %.3fms", sb.variant, float64(t1-t0)/1e6, float64(t2-t1)/1e6, float64(qpc()-t2)/1e6)
	terminate := func(e error) (stubProc, error) {
		pTerminateProcess.Call(pi.Process, 1)
		pCloseHandle.Call(pi.Thread)
		pCloseHandle.Call(pi.Process)
		return fail(e)
	}
	jobNote := ""
	switch {
	case sb.job && reserveCreate:
		jobNote = " job assigned at creation"
	case sb.job:
		if err := windows.AssignProcessToJobObject(sb.jobH, windows.Handle(pi.Process)); err != nil {
			jobNote = fmt.Sprintf(" job assignment failed: %v", err)
		} else {
			jobNote = " job assigned"
		}
	}
	if imp != 0 {
		h := windows.Handle(pi.Thread)
		if err := windows.SetThreadToken(&h, imp); err != nil {
			return terminate(fmt.Errorf("SetThreadToken(impersonation): %w", err))
		}
	}
	if !sb.logged.Swap(true) {
		log.Printf("winstub: sandbox %s: first stub created (pid %d)%s", sb.variant, pi.ProcessId, jobNote)
	}
	return pi, nil
}

// afterPark runs once the anchor thread has parked: the start-up is over, so
// the impersonation token goes and the primary token drops to untrusted.
func (sb *sandbox) afterPark(as *addressSpace) error {
	if !sb.variant.isLockdown() && sb.variant != sbLowbox {
		return nil
	}
	if sb.imp != 0 || sb.lbImpBase != 0 {
		h := windows.Handle(as.hMain)
		if err := windows.SetThreadToken(&h, 0); err != nil {
			return fmt.Errorf("sandbox %s: clearing the impersonation token: %w", sb.variant, err)
		}
	}
	var t windows.Token
	err := windows.OpenProcessToken(windows.Handle(as.h), windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_QUERY, &t)
	if err == nil {
		err = setIL(t, mustSid("S-1-16-0"))
		t.Close()
	}
	if err != nil && !sb.ilWarn.Swap(true) {
		log.Printf("winstub: sandbox %s: lowering the stub token to untrusted failed: %v", sb.variant, err)
	}
	return nil
}

// createStub starts a stub process suspended, as the sandbox variant prescribes.
func (p *Platform) createStub() (stubProc, error) { return p.sandbox.create(p.stubPath) }

// lockDown tightens the stub's token once its anchor has parked.
func (p *Platform) lockDown(as *addressSpace) error { return p.sandbox.afterPark(as) }
