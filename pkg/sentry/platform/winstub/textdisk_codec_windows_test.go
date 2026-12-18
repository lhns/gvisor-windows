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
	"fmt"
	"math/rand"
	"reflect"
	"testing"
	"unsafe"
)

// diskNotStored lists every field of the entry types that the codec does not write
// (ADR 0067), and why. Every other field is written: the round trip below fills each
// one with a value that is not zero, so a field the codec does not handle fails it.
var diskNotStored = map[string]string{
	"textEntry.key":      "the record carries it",
	"textEntry.orig":     "its digest is stored",
	"textEntry.users":    "runtime",
	"textEntry.dropped":  "runtime",
	"textEntry.fromDisk": "set at load",
	"textView.sec":       "a section is created at load",
	"textView.id":        "a section is created at load",
	"textView.fix":       "only a relocated copy has it, and none is stored",
	"textView.delta":     "only a relocated copy has it, and none is stored",
	"sharedRec.v":        "found in the registry at load",
	"patchSnap.veneers":  "set at load",
}

var (
	skipPtr = map[reflect.Type]bool{reflect.TypeOf((*veneerRegistry)(nil)): true, reflect.TypeOf((*sharedVen)(nil)): true}
)

func ownField(v reflect.Value) reflect.Value {
	return reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem()
}

// fillValue sets v, and everything below it that the codec stores, to values that
// are not zero.
func fillValue(v reflect.Value, r *rand.Rand, path string) {
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(int64(r.Intn(1<<20) + 1))
	case reflect.Uint8:
		v.SetUint(uint64(r.Intn(200) + 1))
	case reflect.Uint, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		v.SetUint(uint64(r.Intn(1<<30) + 1))
	case reflect.String:
		v.SetString(fmt.Sprintf("s%d", r.Intn(1000)))
	case reflect.Slice:
		n := r.Intn(3) + 1
		v.Set(reflect.MakeSlice(v.Type(), n, n))
		for i := 0; i < n; i++ {
			fillValue(v.Index(i), r, path+"[]")
		}
	case reflect.Array:
		for i := 0; i < v.Len(); i++ {
			fillValue(v.Index(i), r, path+"[]")
		}
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		for n := r.Intn(3) + 1; n > 0; n-- {
			k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
			fillValue(k, r, path+"{key}")
			fillValue(e, r, path+"{}")
			v.SetMapIndex(k, e)
		}
	case reflect.Pointer:
		if skipPtr[v.Type()] {
			return
		}
		v.Set(reflect.New(v.Type().Elem()))
		fillValue(v.Elem(), r, path)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			name := v.Type().Name() + "." + v.Type().Field(i).Name
			if _, no := diskNotStored[name]; no {
				continue
			}
			fillValue(ownField(v.Field(i)), r, name)
		}
	default:
		panic(fmt.Sprintf("%s: a field of kind %v: teach the codec and this test about it", path, v.Kind()))
	}
}

// zeroStored reports the first stored field of v that is zero.
func zeroStored(v reflect.Value, path string) string {
	switch v.Kind() {
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			if s := zeroStored(v.Index(i), path+"[]"); s != "" {
				return s
			}
		}
	case reflect.Map:
		if v.Len() == 0 {
			return path
		}
		for _, k := range v.MapKeys() {
			if s := zeroStored(v.MapIndex(k), path+"{}"); s != "" {
				return s
			}
		}
	case reflect.Pointer:
		if v.IsNil() {
			return path
		}
		return zeroStored(v.Elem(), path)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			name := v.Type().Name() + "." + v.Type().Field(i).Name
			if _, no := diskNotStored[name]; no {
				continue
			}
			if s := zeroStored(v.Field(i), name); s != "" {
				return s
			}
		}
	default:
		if v.IsZero() {
			return path
		}
	}
	return ""
}

// The fields the decoder checks.
func validEntry(e *textEntry) {
	for i := range e.after.texts {
		t := &e.after.texts[i]
		t.lo, t.hi, t.off, t.size = 0x1000+uint64(i)*0x100, 0x1040+uint64(i)*0x100, 8, 96
	}
	for i := range e.after.shared {
		sh := &e.after.shared[i]
		sh.va, sh.vlen, sh.post = 0x158000+uint64(i)*0x100, 32, 0x158000+uint64(i)*0x100+8
	}
	for i := range e.after.absAt {
		e.after.absAt[i].region = i & 1
	}
	e.orig = nil
	e.after.veneers = nil
}

// TestDiskCodecRoundTrip is the guard of ADR 0067: an entry with every stored field
// filled in is encoded, decoded and compared. A field added to textEntry, patchSnap or
// a type below them that the codec does not write fails it (or, if it should not be
// written, needs a line in diskNotStored with the reason).
func TestDiskCodecRoundTrip(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	e := &textEntry{}
	fillValue(reflect.ValueOf(e).Elem(), r, "textEntry")
	if s := zeroStored(reflect.ValueOf(e).Elem(), "textEntry"); s != "" {
		t.Fatalf("the test did not fill %s", s)
	}
	validEntry(e)
	meta := encodeMeta(e)
	if meta == nil {
		t.Fatalf("an entry with no relocated view was not encoded")
	}
	body := append([]byte(nil), meta...)
	copy(body[diskSumOff:], e.sum[:])
	var secs [][]byte
	for _, tv := range e.after.texts {
		b := make([]byte, tv.size)
		r.Read(b)
		secs = append(secs, b)
		body = append(body, b...)
	}
	got, why := decodeEntry(body, nil)
	if got == nil {
		t.Fatalf("decoding failed: %s", why)
	}
	// The sections hold their bytes; then the handles and ids, which are new, do not count.
	for i, tv := range got.after.texts {
		b := make([]byte, tv.size)
		if err := readSection(tv.sec, b); err != nil || !bytes.Equal(b, secs[i]) {
			t.Errorf("section %d: %v, bytes equal: %v", i, err, bytes.Equal(b, secs[i]))
		}
		pCloseHandle.Call(tv.sec)
		got.after.texts[i].sec, got.after.texts[i].id = 0, 0
		e.after.texts[i].sec, e.after.texts[i].id = 0, 0
	}
	e.fromDisk = true
	if !reflect.DeepEqual(e, got) {
		t.Fatalf("the entry that was decoded differs from the one encoded:\n%s", diffStruct(reflect.ValueOf(e).Elem(), reflect.ValueOf(got).Elem(), "textEntry"))
	}

	// Truncated or damaged bodies fail to parse, never panic.
	for _, n := range []int{0, 1, diskMetaHead, len(meta) / 2, len(meta) - 1, len(body) - 1} {
		if x, _ := decodeEntry(body[:n], nil); x != nil {
			t.Errorf("a body cut to %d bytes decoded", n)
		}
	}
	// A relocated view is not stored.
	e.after.texts[0].fix = []relFix{{1, 2}}
	if encodeMeta(e) != nil {
		t.Errorf("an entry with a relocated view was encoded")
	}
}

// diffStruct names the first field in which a and b differ.
func diffStruct(a, b reflect.Value, path string) string {
	if reflect.DeepEqual(a.Interface(), b.Interface()) {
		return ""
	}
	switch a.Kind() {
	case reflect.Pointer:
		if !a.IsNil() && !b.IsNil() {
			return diffStruct(a.Elem(), b.Elem(), path)
		}
	case reflect.Struct:
		for i := 0; i < a.NumField(); i++ {
			if s := diffStruct(ownReadable(a.Field(i)), ownReadable(b.Field(i)), path+"."+a.Type().Field(i).Name); s != "" {
				return s
			}
		}
	}
	return fmt.Sprintf("%s: %v, want %v", path, safeIface(b), safeIface(a))
}

func ownReadable(v reflect.Value) reflect.Value {
	if v.CanAddr() {
		return ownField(v)
	}
	c := reflect.New(v.Type()).Elem()
	c.Set(v) // (not for unexported fields of a non-addressable struct: callers pass addressable ones)
	return c
}

func safeIface(v reflect.Value) any {
	if v.CanInterface() {
		return v.Interface()
	}
	return "(unexported)"
}

// TestDiskCodecClasses: the table names real fields (a renamed or removed field must
// not leave a stale line that hides a new one).
func TestDiskCodecClasses(t *testing.T) {
	seen := map[string]bool{}
	var walk func(rt reflect.Type)
	visited := map[reflect.Type]bool{}
	walk = func(rt reflect.Type) {
		switch rt.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array:
			walk(rt.Elem())
		case reflect.Map:
			walk(rt.Key())
			walk(rt.Elem())
		case reflect.Struct:
			if visited[rt] {
				return
			}
			visited[rt] = true
			for i := 0; i < rt.NumField(); i++ {
				f := rt.Field(i)
				name := rt.Name() + "." + f.Name
				if _, no := diskNotStored[name]; no {
					seen[name] = true
					continue
				}
				walk(f.Type)
			}
		}
	}
	walk(reflect.TypeOf(textEntry{}))
	for name := range diskNotStored {
		if !seen[name] {
			t.Errorf("diskNotStored lists %s, which is not a field of the entry types", name)
		}
	}
}

func TestDiskParseBuildID(t *testing.T) {
	b := append(bytes.Repeat([]byte{0}, 100), []byte("\xff Go build ID: \"abc/def-ghi\"\n \xff")...)
	if got := parseBuildID(b); got != "abc/def-ghi" {
		t.Errorf("parseBuildID = %q", got)
	}
	if got := parseBuildID([]byte("no id here")); got != "" {
		t.Errorf("parseBuildID of nothing = %q", got)
	}
	if goBuildID() == "" {
		t.Errorf("this test binary has no Go build ID: the text cache on disk would be off in it")
	}
}
