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
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// AppContainer stubs on the reserved creation (WINSTUB_SANDBOX=lowbox).
//
// CreateProcess builds an AppContainer's token itself (kernelbase), so the
// appcontainer and lpac variants cannot use NtCreateUserProcess. Here the engine
// builds the low-box token with NtCreateLowBoxToken and hands it over as the
// primary token attribute, with the all-application-packages opt-out (LPAC) as a
// PS attribute of its own. The package SID is random: no AppContainer profile
// is created, so there is nothing to register, cache or clean up.

var pNtCreateLowBoxToken = ntd.NewProc("NtCreateLowBoxToken")
var pNtCreateDirectoryObject = ntd.NewProc("NtCreateDirectoryObject")

const (
	psAttrAllAppPackages = 21 | 0x20000 // PsAttributeAllApplicationPackagesPolicy, input (PROCESS_CREATION_ALL_APPLICATION_PACKAGES_*)
	tokenAllAccess       = 0xF01FF
	directoryAllAccess   = 0xF000F
	objCaseInsensitive   = 0x40
	objOpenIf            = 0x80

	// ALL RESTRICTED APPLICATION PACKAGES: LPAC processes match it.
	sidAllRestrictedAppPackages = "S-1-15-2-2"
)

// lowboxOpts are the experiment's knobs (results 3v):
// WINSTUB_LOWBOX_BASE=self|lockdown (the token the low box is made from),
// WINSTUB_LOWBOX_SID=as|engine (a package SID per stub or one per engine),
// WINSTUB_LOWBOX_DIR=0|1 (create the AppContainer's named-object directory).
type lowboxOpts struct {
	lockdownBase bool
	sidPerAS     bool
	dir          bool
}

// lowboxFixed runs the fixed-base stub with forced relocation off
// (WINSTUB_LOWBOX_IMAGE=fixed).
var lowboxFixed = os.Getenv("WINSTUB_LOWBOX_IMAGE") == "fixed"

func parseLowboxOpts() lowboxOpts {
	return lowboxOpts{
		lockdownBase: os.Getenv("WINSTUB_LOWBOX_BASE") != "self",
		sidPerAS:     os.Getenv("WINSTUB_LOWBOX_SID") != "engine",
		dir:          os.Getenv("WINSTUB_LOWBOX_DIR") == "1",
	}
}

// randomPackageSid returns an AppContainer SID (S-1-15-2 and seven random
// sub-authorities) that no installed package has.
func randomPackageSid() (*windows.SID, error) {
	var b [28]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	var s strings.Builder
	s.WriteString("S-1-15-2")
	for i := 0; i < 7; i++ {
		fmt.Fprintf(&s, "-%d", binary.LittleEndian.Uint32(b[4*i:]))
	}
	return windows.StringToSid(s.String())
}

// lowboxDir creates \Sessions\<n>\AppContainerNamedObjects\<sid>, which
// CreateProcess makes for an AppContainer (kernelbase opens it at start-up).
func lowboxDir(sid *windows.SID) (windows.Handle, error) {
	var sess uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sess); err != nil {
		return 0, fmt.Errorf("ProcessIdToSessionId: %w", err)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return 0, err
	}
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:(A;;GA;;;%s)(A;;GA;;;%s)(A;;GA;;;SY)S:(ML;;NW;;;LW)", sid, u.User.Sid))
	if err != nil {
		return 0, fmt.Errorf("directory security descriptor: %w", err)
	}
	name, err := windows.NewNTUnicodeString(fmt.Sprintf(`\Sessions\%d\AppContainerNamedObjects\%s`, sess, sid))
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{ObjectName: name, Attributes: objCaseInsensitive | objOpenIf, SecurityDescriptor: sd}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	r, _, _ := pNtCreateDirectoryObject.Call(uintptr(unsafe.Pointer(&h)), directoryAllAccess, uintptr(unsafe.Pointer(&oa)))
	runtime.KeepAlive(name)
	runtime.KeepAlive(sd)
	if r != 0 && r != 0x40000000 { // STATUS_OBJECT_NAME_EXISTS
		return 0, fmt.Errorf("NtCreateDirectoryObject: %#x", r)
	}
	return h, nil
}

// lowboxToken is NtCreateLowBoxToken(base, sid, no capabilities, handles).
func lowboxToken(base windows.Token, sid *windows.SID, handles []windows.Handle) (windows.Token, error) {
	var hp *windows.Handle
	if len(handles) > 0 {
		hp = &handles[0]
	}
	var t windows.Token
	r, _, _ := pNtCreateLowBoxToken.Call(uintptr(unsafe.Pointer(&t)), uintptr(base), tokenAllAccess, 0,
		uintptr(unsafe.Pointer(sid)), 0, 0, uintptr(len(handles)), uintptr(unsafe.Pointer(hp)))
	if r != 0 {
		return 0, fmt.Errorf("NtCreateLowBoxToken: %#x", r)
	}
	return t, nil
}

// lowboxSet is the tokens of one package SID: the primary token and, on the
// lockdown base, the start-up impersonation token (low box as well: a low-box
// process cannot impersonate a token of another package).
type lowboxSet struct {
	sid          *windows.SID
	primary, imp windows.Token
}

func (l *lowboxSet) close() {
	for _, t := range []windows.Token{l.primary, l.imp} {
		if t != 0 {
			t.Close()
		}
	}
}

// newLowbox makes the tokens of a new package SID from the sandbox's base tokens.
func (sb *sandbox) newLowbox() (*lowboxSet, error) {
	t0 := qpc()
	sid, err := randomPackageSid()
	if err != nil {
		return nil, err
	}
	var handles []windows.Handle
	if sb.lb.dir {
		d, err := lowboxDir(sid)
		if err != nil {
			return nil, err
		}
		defer windows.CloseHandle(d) // the token holds it
		handles = append(handles, d)
	}
	l := &lowboxSet{sid: sid}
	if l.primary, err = lowboxToken(sb.lbBase, sid, handles); err != nil {
		return nil, err
	}
	if sb.lbImpBase != 0 {
		// NtCreateLowBoxToken returns a primary token; the thread needs an
		// impersonation one.
		t, err := lowboxToken(sb.lbImpBase, sid, handles)
		if err != nil {
			l.close()
			return nil, fmt.Errorf("impersonation: %w", err)
		}
		err = windows.DuplicateTokenEx(t, windows.TOKEN_ALL_ACCESS, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &l.imp)
		t.Close()
		if err != nil {
			l.close()
			return nil, fmt.Errorf("impersonation: DuplicateTokenEx: %w", err)
		}
	}
	Trace("lowbox: tokens for %s in %.3fms", sid, float64(qpc()-t0)/1e6)
	return l, nil
}

// buildLowbox prepares the base tokens.
func (sb *sandbox) buildLowbox(stubPath string) error {
	sb.lb = parseLowboxOpts()
	if sb.lb.lockdownBase {
		if err := sb.buildLockdown(); err != nil {
			return err
		}
		sb.lbBase, sb.lbImpBase = sb.primary, sb.imp
		sb.primary, sb.imp = 0, 0
	} else {
		self, err := selfToken()
		if err != nil {
			return err
		}
		sb.lbBase = self
	}
	// No grant on the image: the reserved creation opens it as the engine
	// (results 3v, TestStubLowboxProbe).
	if !sb.lb.sidPerAS {
		l, err := sb.newLowbox()
		if err != nil {
			return err
		}
		sb.lbEngine = l
	}
	return nil
}

// lowboxFor returns the tokens for the next stub and whether the caller owns them.
func (sb *sandbox) lowboxFor() (*lowboxSet, bool, error) {
	if sb.lbEngine != nil {
		return sb.lbEngine, false, nil
	}
	l, err := sb.newLowbox()
	return l, true, err
}
