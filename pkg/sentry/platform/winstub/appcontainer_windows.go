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
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// AppContainer stubs on the reserved creation (WINSTUB_SANDBOX=appcontainer).
//
// CreateProcess builds an AppContainer's token itself (kernelbase), so it cannot
// be used with NtCreateUserProcess. The engine builds the low-box token with
// NtCreateLowBoxToken from the lockdown tokens and hands it over as the primary
// token attribute, with the all-application-packages opt-out (LPAC) as a PS
// attribute of its own. The package SID is random and fresh for each stub, so
// stubs cannot open each other's objects and nothing is registered, cached or
// cleaned up: no AppContainer profile, no named-object directory, no file grant.
//
// A low-box token makes the kernel relocate the image: the fixed-base stub
// fails with {Illegal System DLL Relocation} (0xC0000269), so the stub runs as
// its relocatable copy (writeReloc) with bottom-up and high-entropy ASLR off
// (mitASLROff), which keeps its PEB, TEB and stack out of the guest range
// (results 3z, ADR 0050).

var pNtCreateLowBoxToken = ntd.NewProc("NtCreateLowBoxToken")

const (
	psAttrAllAppPackages = 21 | 0x20000 // PsAttributeAllApplicationPackagesPolicy, input (PROCESS_CREATION_ALL_APPLICATION_PACKAGES_*)
	tokenAllAccess       = 0xF01FF
)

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

// lowBoxToken is NtCreateLowBoxToken(base, sid, no capabilities, no handles).
func lowBoxToken(base windows.Token, sid *windows.SID) (windows.Token, error) {
	var t windows.Token
	r, _, _ := wcall(pNtCreateLowBoxToken, uintptr(unsafe.Pointer(&t)), uintptr(base), tokenAllAccess, 0,
		uintptr(unsafe.Pointer(sid)), 0, 0, 0, 0)
	if r != 0 {
		return 0, fmt.Errorf("NtCreateLowBoxToken: %#x", r)
	}
	return t, nil
}

// appContainerTokens are the tokens of one package SID: the primary token and
// the start-up impersonation token (low box as well: a low-box process cannot
// impersonate a token of another package).
type appContainerTokens struct {
	primary, imp windows.Token
}

func (l *appContainerTokens) close() {
	for _, t := range []windows.Token{l.primary, l.imp} {
		if t != 0 {
			t.Close()
		}
	}
}

// newAppContainerTokens makes the tokens of a new package SID from the lockdown
// tokens.
func (sb *sandbox) newAppContainerTokens() (*appContainerTokens, error) {
	t0 := qpc()
	sid, err := randomPackageSid()
	if err != nil {
		return nil, err
	}
	l := &appContainerTokens{}
	if l.primary, err = lowBoxToken(sb.lockPrimary, sid); err != nil {
		return nil, err
	}
	// NtCreateLowBoxToken returns a primary token; the thread needs an
	// impersonation one.
	t, err := lowBoxToken(sb.lockImp, sid)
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
	Trace("appcontainer: tokens for %s in %.3fms", sid, float64(qpc()-t0)/1e6)
	return l, nil
}

// buildAppContainer prepares the lockdown tokens the low-box tokens are made from.
func (sb *sandbox) buildAppContainer() error {
	if err := sb.buildLockdown(); err != nil {
		return err
	}
	sb.lockPrimary, sb.lockImp = sb.primary, sb.imp
	sb.primary, sb.imp = 0, 0
	return nil
}
