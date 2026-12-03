//go:build windows

package winhost

import (
	"os"
	"path/filepath"
	"testing"
)

// lchown changes the link's own owner, also of a dangling link, and leaves the
// target alone (an image unpacker lchowns every symlink of a layer).
func testSymlinkOwner(t *testing.T, emulate bool) {
	fs, dir := newFS(t, Options{EmulateSymlinks: emulate})
	root := fs.Root()
	tgt := mustCreate(t, fs, root, "target", Spec{Mode: 0o640, UID: 5, GID: 6})
	if err := fs.SetXattr(tgt.ID, "user.k", []byte("v"), 0); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, target string }{{"dangling", "missing"}, {"live", "target"}, {"deep", "../lib/missing/x"}} {
		l := mustCreate(t, fs, root, c.name, Spec{Mode: SIFLNK | 0o777, Target: c.target})
		fi, err := os.Lstat(filepath.Join(dir, c.name))
		if err != nil {
			t.Fatal(err)
		}
		native := fi.Mode()&os.ModeSymlink != 0
		t.Logf("%s -> %s: native NTFS symlink %v", c.name, c.target, native)
		if !emulate && !native && c.name == "dangling" {
			t.Skip("this user cannot create NTFS symlinks: covered by the emulated case")
		}
		if err := fs.SetAttr(l.ID, SetAttr{HasUID: true, UID: 1000, HasGID: true, GID: 1000}); err != nil {
			t.Errorf("lchown %s -> %s: %v", c.name, c.target, err)
			continue
		}
		check := func(fs *FS, when string) {
			st, err := fs.Stat(l.ID)
			if err != nil || st.Mode != SIFLNK|0o777 || st.UID != 1000 || st.GID != 1000 {
				t.Errorf("%s: %s -> %s: mode %#o owner %d:%d, %v; want a link owned by 1000:1000", when, c.name, c.target, st.Mode, st.UID, st.GID, err)
			}
			if got, err := fs.Readlink(l.ID); err != nil || got != c.target {
				t.Errorf("%s: readlink %s = %q, %v", when, c.name, got, err)
			}
			st, err = fs.Lookup(root, c.name)
			if err != nil || st.UID != 1000 || st.GID != 1000 {
				t.Errorf("%s: lookup %s: owner %d:%d, %v", when, c.name, st.UID, st.GID, err)
			}
		}
		check(fs, "same mount")
		fs2, err := Open(dir, Options{EmulateSymlinks: emulate})
		if err != nil {
			t.Fatal(err)
		}
		check(fs2, "reopened mount")
		fs2.Close()
	}
	// A link created with an owner other than the mount's default keeps it.
	l := mustCreate(t, fs, root, "owned", Spec{Mode: SIFLNK | 0o777, UID: 1000, GID: 1001, Target: "nowhere"})
	if l.UID != 1000 || l.GID != 1001 {
		t.Errorf("created link: owner %d:%d, want 1000:1001", l.UID, l.GID)
	}
	fs3, err := Open(dir, Options{EmulateSymlinks: emulate})
	if err != nil {
		t.Fatal(err)
	}
	defer fs3.Close()
	if st, err := fs3.Lookup(fs3.Root(), "owned"); err != nil || st.UID != 1000 || st.GID != 1001 {
		t.Errorf("created link after reopening: owner %d:%d, %v", st.UID, st.GID, err)
	}
	// The live link's target is untouched.
	st, err := fs3.Lookup(fs3.Root(), "target")
	if err != nil || st.Mode != SIFREG|0o640 || st.UID != 5 || st.GID != 6 {
		t.Errorf("target after lchown of a link to it: mode %#o owner %d:%d, %v", st.Mode, st.UID, st.GID, err)
	}
	if v, err := fs3.GetXattr(st.ID, "user.k"); err != nil || string(v) != "v" {
		t.Errorf("target's xattr after lchown of a link to it: %q, %v", v, err)
	}
}

func TestSymlinkOwnerNative(t *testing.T)   { testSymlinkOwner(t, false) }
func TestSymlinkOwnerEmulated(t *testing.T) { testSymlinkOwner(t, true) }

// A chown that arrives with a mode change (a layer copy that chowns every
// file: storage-chown-by-maps) must not fail on a native symlink: its mode is
// meaningless, as on Linux. The owner is applied, the mode stays 0777.
func TestSymlinkChownWithModeIgnoresMode(t *testing.T) {
	fs, _ := newFS(t, Options{})
	l := mustCreate(t, fs, fs.Root(), "cert.pem", Spec{Mode: SIFLNK | 0o777, Target: "certs/ca-certificates.crt"})
	st, err := fs.Stat(l.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st.Native&attrReparse == 0 {
		t.Skip("this user cannot create NTFS symlinks")
	}
	err = fs.SetAttr(l.ID, SetAttr{HasMode: true, Mode: 0o777, HasUID: true, UID: 100000, HasGID: true, GID: 100000})
	if err != nil {
		t.Fatalf("chown with a mode on a symlink: %v", err)
	}
	if err := fs.SetAttr(l.ID, SetAttr{HasMode: true, Mode: 0o600}); err != nil {
		t.Fatalf("chmod of a symlink: %v", err)
	}
	st, err = fs.Stat(l.ID)
	if err != nil || st.Mode != SIFLNK|0o777 || st.UID != 100000 || st.GID != 100000 {
		t.Errorf("after: mode %#o owner %d:%d, %v; want 0777 link owned by 100000:100000", st.Mode, st.UID, st.GID, err)
	}
}
