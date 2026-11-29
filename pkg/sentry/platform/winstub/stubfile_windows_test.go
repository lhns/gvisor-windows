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
	"os"
	"testing"
)

// The stub file is written once per image and reused; a damaged one is
// replaced.
func TestStubFileReused(t *testing.T) {
	dir := t.TempDir()
	image := stubImage()
	p1, err := stubFileIn(dir, image)
	if err != nil {
		t.Fatal(err)
	}
	st1, _ := os.Stat(p1)
	p2, err := stubFileIn(dir, image)
	if err != nil || p2 != p1 {
		t.Fatalf("second call: %q, %v; want %q", p2, err, p1)
	}
	if st2, _ := os.Stat(p2); !os.SameFile(st1, st2) || !st2.ModTime().Equal(st1.ModTime()) {
		t.Errorf("the file was rewritten")
	}
	if err := os.WriteFile(p1, []byte("damaged"), 0o644); err != nil {
		t.Fatal(err)
	}
	if p3, err := stubFileIn(dir, image); err != nil || p3 != p1 {
		t.Fatalf("after damage: %q, %v", p3, err)
	}
	if b, _ := os.ReadFile(p1); !bytes.Equal(b, image) {
		t.Errorf("the damaged file was not replaced")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Errorf("%d files in the folder, want 1", len(ents))
	}
	if p4, err := stubFileIn(dir, append([]byte{}, image[:len(image)-1]...)); err != nil || p4 == p1 {
		t.Errorf("another image: %q, %v; want a path other than %q", p4, err, p1)
	}
}
