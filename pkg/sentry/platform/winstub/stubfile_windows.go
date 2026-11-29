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
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// stubFile returns the path of the stub executable with the given image: one
// file per image, named by its hash, next to runsc.exe if that folder is
// writable (podman-portable's version folder), else in the per-user cache
// (%LOCALAPPDATA%\gvisor-windows\stub). A file already there with the same
// bytes is reused, so every start runs the same file from the same place, as
// installed software does (ADR 0026).
func stubFile(image []byte) (string, error) {
	var dirs []string
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	if cache, err := os.UserCacheDir(); err == nil {
		dirs = append(dirs, filepath.Join(cache, "gvisor-windows", "stub"))
	}
	var errs []error
	for _, dir := range dirs {
		path, err := stubFileIn(dir, image)
		if err == nil {
			return path, nil
		}
		errs = append(errs, err)
	}
	return "", fmt.Errorf("winstub: stub image: %w", errors.Join(errs...))
}

// stubFileIn makes sure dir holds the stub with this image and returns its
// path. A new file is written beside it and renamed into place, so a
// concurrent runsc sees either no file or the whole one.
func stubFileIn(dir string, image []byte) (string, error) {
	sum := sha256.Sum256(image)
	path := filepath.Join(dir, "winstub-"+hex.EncodeToString(sum[:8])+".exe")
	if b, err := os.ReadFile(path); err == nil && bytes.Equal(b, image) {
		return path, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "winstub-*.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	_, err = f.Write(image)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		// Another runsc may have put the same file there (and may be running it,
		// which makes a rename over it fail).
		if b, rerr := os.ReadFile(path); rerr == nil && bytes.Equal(b, image) {
			return path, nil
		}
		return "", err
	}
	return path, nil
}
