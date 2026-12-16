// Copyright 2023 The gVisor Authors.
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

package kernel

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

// joinNewSessionKeyringLocked creates a new session keyring with the given
// description, and joins it immediately.
// Preconditions: t.mu is held.
//
// +checklocks:t.mu
func (t *Task) joinNewSessionKeyringLocked(newKeyDesc string, newKeyPerms auth.KeyPermissions) (*auth.Key, error) {
	creds := t.Credentials()
	maxKeys := int(t.Kernel().MaxKeySetSize.Load())
	sessionKeyring, err := t.UserNamespace().Keys.Add(newKeyDesc, creds, newKeyPerms, maxKeys)
	if err != nil {
		return nil, err
	}
	t.Debugf("Joining newly-created session keyring with ID %d, permissions %v", sessionKeyring.ID, newKeyPerms)
	// Add returned the key with the reference for t.
	t.setSessionKeyringLocked(sessionKeyring)
	return sessionKeyring, nil
}

// setSessionKeyringLocked makes key (whose reference the caller already took
// for t) the task's session keyring and drops the reference on the previous
// one. The previous key's set mutex is taken under t.mu, which matches the
// order of Task.mu before KeySet.mu.
//
// Preconditions: t.mu is held.
//
// +checklocks:t.mu
func (t *Task) setSessionKeyringLocked(key *auth.Key) {
	old := t.sessionKeyring
	t.sessionKeyring = key
	if old != nil {
		old.DecRef()
	}
}

// JoinSessionKeyring causes the task to join a keyring with the given
// key description (not ID).
// If `keyDesc` is nil, then the task joins a newly-instantiated session
// keyring instead.
func (t *Task) JoinSessionKeyring(keyDesc *string) (*auth.Key, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	creds := t.Credentials()
	possessed := creds.PossessedKeys(t.sessionKeyring, nil, nil)
	var sessionKeyring *auth.Key
	newKeyPerms := auth.DefaultUnnamedSessionKeyringPermissions
	newKeyDesc := auth.DefaultSessionKeyringName
	if keyDesc != nil {
		creds.UserNamespace.Keys.ForEach(func(k *auth.Key) bool {
			if k.Description == *keyDesc && creds.HasKeyPermission(k, possessed, auth.KeySearch) {
				// Take the reference under the set's lock so that a concurrent
				// DecRef to zero cannot remove k after we found it.
				k.IncRef()
				sessionKeyring = k
				return true
			}
			return false
		})
		if sessionKeyring != nil {
			t.Debugf("Joining existing session keyring with ID %d", sessionKeyring.ID)
			t.setSessionKeyringLocked(sessionKeyring)
			return sessionKeyring, nil
		}
		newKeyDesc = *keyDesc
		newKeyPerms = auth.DefaultNamedSessionKeyringPermissions
	}
	return t.joinNewSessionKeyringLocked(newKeyDesc, newKeyPerms)
}

// userKeyringLocked returns the user keyring (or the user session keyring if
// session is set) of the task's real UID, creating it on first use.
//
// Preconditions: t.mu is held.
//
// +checklocks:t.mu
func (t *Task) userKeyringLocked(session bool) (*auth.Key, error) {
	creds := t.Credentials()
	// Linux names these after the UID as seen from the key's user namespace;
	// an unmapped UID prints as the overflow ID.
	uid := creds.UserNamespace.MapFromKUID(creds.RealKUID)
	if !uid.Ok() {
		uid = auth.OverflowUID
	}
	desc := fmt.Sprintf("_uid.%d", uid)
	if session {
		desc = fmt.Sprintf("_uid_ses.%d", uid)
	}
	return creds.UserNamespace.Keys.FindOrAddUserKeyring(desc, creds.RealKUID, auth.UserKeyringPermissions, int(t.Kernel().MaxKeySetSize.Load()))
}

// lookupKeyLocked resolves a key ID without checking permissions. The caller
// must check the permissions required by its operation. If the session keyring
// is requested but unset, it is implicitly initialized.
//
// Preconditions: t.mu is held.
//
// +checklocks:t.mu
func (t *Task) lookupKeyLocked(keyID auth.KeySerial) (*auth.Key, error) {
	switch {
	case keyID == linux.KEY_SPEC_SESSION_KEYRING:
		if t.sessionKeyring == nil {
			return t.joinNewSessionKeyringLocked(auth.DefaultSessionKeyringName, auth.DefaultUnnamedSessionKeyringPermissions)
		}
		return t.sessionKeyring, nil
	case keyID == linux.KEY_SPEC_USER_KEYRING:
		return t.userKeyringLocked(false)
	case keyID == linux.KEY_SPEC_USER_SESSION_KEYRING:
		return t.userKeyringLocked(true)
	// Thread and process keyrings are never instantiated, and there is no
	// request-key machinery.
	case keyID == linux.KEY_SPEC_THREAD_KEYRING, keyID == linux.KEY_SPEC_PROCESS_KEYRING,
		keyID == linux.KEY_SPEC_REQKEY_AUTH_KEY, keyID == linux.KEY_SPEC_REQUESTOR_KEYRING:
		return nil, linuxerr.ENOKEY
	case keyID <= 0:
		// Zero, the group keyring (unsupported in Linux too) and unknown IDs.
		return nil, linuxerr.EINVAL
	}
	// The session keyring may belong to a previous user namespace.
	if key := t.sessionKeyring; key != nil && key.ID == keyID {
		return key, nil
	}
	return t.UserNamespace().Keys.Lookup(keyID)
}

// LookupKey looks up a key by ID and checks search permission using this task's
// credentials. keyID may be KEY_SPEC_SESSION_KEYRING.
func (t *Task) LookupKey(keyID auth.KeySerial) (*auth.Key, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	key, err := t.lookupKeyLocked(keyID)
	if err != nil {
		return nil, err
	}
	creds := t.Credentials()
	if !creds.HasKeyPermission(key, creds.PossessedKeys(t.sessionKeyring, nil, nil), auth.KeySearch) {
		return nil, linuxerr.EACCES
	}
	return key, nil
}

// SetPermsOnKey sets the permission bits on the given key using the task's
// credentials. keyID may be KEY_SPEC_SESSION_KEYRING.
func (t *Task) SetPermsOnKey(keyID auth.KeySerial, perms auth.KeyPermissions) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	key, err := t.lookupKeyLocked(keyID)
	if err != nil {
		return err
	}
	creds := t.Credentials()
	possessed := creds.PossessedKeys(t.sessionKeyring, nil, nil)
	return key.SetPermsIfAllowed(creds, possessed, perms)
}

// CanReadKey looks up a key by ID and checks that this task may read it: the
// key grants Read, or the task possesses it and it grants Search. Lookup
// failures other than a missing key are reported as ENOKEY like Linux does.
func (t *Task) CanReadKey(keyID auth.KeySerial) (*auth.Key, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	key, err := t.lookupKeyLocked(keyID)
	if err != nil {
		return nil, linuxerr.ENOKEY
	}
	creds := t.Credentials()
	possessed := creds.PossessedKeys(t.sessionKeyring, nil, nil)
	if creds.HasKeyPermission(key, possessed, auth.KeyRead) {
		return key, nil
	}
	if possessed.Possesses(key) && creds.HasKeyPermission(key, possessed, auth.KeySearch) {
		return key, nil
	}
	return nil, linuxerr.EACCES
}
