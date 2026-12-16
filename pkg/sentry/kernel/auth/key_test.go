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

package auth

import "testing"

func keyCount(s *KeySet) int {
	n := 0
	s.ForEach(func(*Key) bool { n++; return false })
	return n
}

func TestKeyFreedAtLastDecRef(t *testing.T) {
	var s KeySet
	creds := &Credentials{}
	k, err := s.Add("_ses", creds, DefaultUnnamedSessionKeyringPermissions, MaxSetSize)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	k.IncRef() // A second holder.
	k.DecRef()
	if _, err := s.Lookup(k.ID); err != nil {
		t.Fatalf("key removed while still referenced: %v", err)
	}
	k.DecRef()
	if _, err := s.Lookup(k.ID); err == nil {
		t.Fatalf("key still present after last DecRef")
	}
	if n := keyCount(&s); n != 0 {
		t.Fatalf("keyCount = %d, want 0", n)
	}
}

func TestKeySetQuotaRecovers(t *testing.T) {
	var s KeySet
	creds := &Credentials{}
	// Without freeing, the 201st Add would fail with EDQUOT.
	for i := 0; i < 3*MaxSetSize; i++ {
		k, err := s.Add("_ses", creds, DefaultUnnamedSessionKeyringPermissions, MaxSetSize)
		if err != nil {
			t.Fatalf("Add %d: %v", i, err)
		}
		k.DecRef()
	}
}

func TestUserKeyringKept(t *testing.T) {
	var s KeySet
	k, err := s.FindOrAddUserKeyring("_uid_ses.0", 0, UserKeyringPermissions, MaxSetSize)
	if err != nil {
		t.Fatalf("FindOrAddUserKeyring: %v", err)
	}
	// A task joins it as its session keyring and leaves again.
	k.IncRef()
	k.DecRef()
	k.DecRef()
	k.DecRef()
	got, err := s.FindOrAddUserKeyring("_uid_ses.0", 0, UserKeyringPermissions, MaxSetSize)
	if err != nil || got != k {
		t.Fatalf("user keyring was removed or replaced: got %v, err %v", got, err)
	}
}

func TestRemoveSkipsKeyReferencedAgain(t *testing.T) {
	var s KeySet
	k, err := s.Add("named", &Credentials{}, DefaultNamedSessionKeyringPermissions, MaxSetSize)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	// A joiner took a reference after the count reached zero but before remove
	// ran.
	k.refs.Store(1)
	s.remove(k)
	if _, err := s.Lookup(k.ID); err != nil {
		t.Fatalf("referenced key was removed: %v", err)
	}
}
