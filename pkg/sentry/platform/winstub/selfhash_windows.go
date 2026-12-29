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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

var _ platform.ModuleHasher = (*addressSpace)(nil)

// The HMAC of a BoringCrypto module as the process runs it (ADR 0084). The module
// hashes its own text at load, and the text of a patched process is the patched
// copy; the memory manager writes the value this returns over the one the file holds.

// moduleMemo remembers the last modules hashed, by their bytes: the patched text
// of a module is the same in every process that maps it (the text cache gives the
// same patch), and comparing 350 KB costs a fraction of hashing them. The memo is
// not kept on disk; a process of another start hashes once.
var moduleMemo struct {
	mu   sync.Mutex
	ents []memoMod // most recent last
}

// moduleMemoMax bounds the memo (a libcrypto's module is 350 KB).
const moduleMemoMax = 8

type memoMod struct {
	text, rodata []byte
	sum          [32]byte
}

// PatchedModuleHMAC implements platform.ModuleHasher.PatchedModuleHMAC.
func (as *addressSpace) PatchedModuleHMAC(textAR hostarch.AddrRange, rodata []byte, orig [32]byte) (sum [32]byte, patched bool, err error) {
	if as.dead.Load() || as.released.Load() {
		return sum, false, errors.New("the address space has ended")
	}
	n := int(textAR.Length())
	text, ok := as.readStub(uint64(textAR.Start), n)
	if !ok {
		return sum, false, fmt.Errorf("cannot read the text at %v", textAR)
	}
	if sum, ok = moduleMemoGet(text, rodata); ok {
		if profkeys.On {
			profkeys.Count("winstub module HMAC: memo hit", 0)
		}
	} else {
		sum = moduleHMAC(text, rodata)
		moduleMemoPut(text, rodata, sum)
		if profkeys.On {
			profkeys.Count("winstub module HMAC: hashed", int64(n))
		}
	}
	return sum, sum != orig, nil
}

// moduleHMAC is what BoringCrypto computes (elfdata.ModuleHMAC; the platform does
// not import the memory manager's packages).
func moduleHMAC(text, rodata []byte) [32]byte {
	mac := hmac.New(sha256.New, make([]byte, 64))
	var l [8]byte
	binary.LittleEndian.PutUint64(l[:], uint64(len(text)))
	mac.Write(l[:])
	mac.Write(text)
	binary.LittleEndian.PutUint64(l[:], uint64(len(rodata)))
	mac.Write(l[:])
	mac.Write(rodata)
	var sum [32]byte
	mac.Sum(sum[:0])
	return sum
}

func moduleMemoGet(text, rodata []byte) ([32]byte, bool) {
	moduleMemo.mu.Lock()
	defer moduleMemo.mu.Unlock()
	for i := len(moduleMemo.ents) - 1; i >= 0; i-- {
		if e := &moduleMemo.ents[i]; bytes.Equal(e.text, text) && bytes.Equal(e.rodata, rodata) {
			return e.sum, true
		}
	}
	return [32]byte{}, false
}

func moduleMemoPut(text, rodata []byte, sum [32]byte) {
	moduleMemo.mu.Lock()
	defer moduleMemo.mu.Unlock()
	if len(moduleMemo.ents) >= moduleMemoMax {
		moduleMemo.ents = append(moduleMemo.ents[:0], moduleMemo.ents[1:]...)
	}
	moduleMemo.ents = append(moduleMemo.ents, memoMod{text: text, rodata: bytes.Clone(rodata), sum: sum})
}
