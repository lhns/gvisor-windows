//go:build windows

package winhost

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// mkJunction creates the NTFS junction link -> target (no privilege needed).
func mkJunction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("cannot create a junction: %v: %s", err, out)
	}
}

// junctionRoot makes root\inner\f, root\sub and an unrelated folder outside.
func junctionRoot(t *testing.T) (fs *FS, root, outside string) {
	t.Helper()
	fs, root = newFS(t, Options{})
	if err := os.MkdirAll(filepath.Join(root, "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "inner", "f"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	return fs, root, t.TempDir()
}

// guestPath is the absolute guest path expected for the host folder p (the
// temp dir may be in 8.3 form: the link target is the long name).
func guestPath(t *testing.T, p string) string {
	t.Helper()
	long, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return "/" + strings.ToLower(long[:1]) + "/" + strings.ReplaceAll(long[3:], `\`, "/")
}

func lookup(t *testing.T, fs *FS, dir ID, name string) Attr {
	t.Helper()
	a, err := fs.Lookup(dir, name)
	if err != nil {
		t.Fatalf("Lookup %s: %v", name, err)
	}
	return a
}

// A junction (or an absolute NTFS symlink) to a place inside the shared
// folder is a symlink with a relative target, from the link's own directory.
func TestJunctionIntoRootIsRelativeSymlink(t *testing.T) {
	fs, root, _ := junctionRoot(t)
	mkJunction(t, filepath.Join(root, "in-j"), filepath.Join(root, "inner"))
	mkJunction(t, filepath.Join(root, "sub", "deep-j"), filepath.Join(root, "inner"))
	mkJunction(t, filepath.Join(root, "up-j"), root)
	for _, c := range []struct{ dir, name, want string }{
		{"", "in-j", "inner"},
		{"sub", "deep-j", "../inner"},
		{"", "up-j", "."},
	} {
		d := fs.Root()
		if c.dir != "" {
			d = lookup(t, fs, d, c.dir).ID
		}
		a := lookup(t, fs, d, c.name)
		if a.Mode != SIFLNK|0o777 {
			t.Errorf("%s: mode %#o, want a symlink 0777", c.name, a.Mode)
		}
		if got, err := fs.Readlink(a.ID); err != nil || got != c.want {
			t.Errorf("%s: Readlink = %q, %v; want %q", c.name, got, err, c.want)
		}
		if st, err := fs.Stat(a.ID); err != nil || st.Mode != SIFLNK|0o777 {
			t.Errorf("%s: Stat mode %#o, %v", c.name, st.Mode, err)
		}
	}
	found := false
	err := fs.ReadDir(fs.Root(), func(d Dirent) bool {
		if d.Name == "in-j" {
			found = true
			if d.Type != 10 {
				t.Errorf("listing: in-j has type %d, want DT_LNK (10)", d.Type)
			}
		}
		return true
	})
	if err != nil || !found {
		t.Errorf("listing: found %v, %v", found, err)
	}
}

func TestJunctionOutOfRootIsAbsoluteGuestPath(t *testing.T) {
	fs, root, outside := junctionRoot(t)
	mkJunction(t, filepath.Join(root, "escape-j"), outside)
	a := lookup(t, fs, fs.Root(), "escape-j")
	if a.Mode != SIFLNK|0o777 {
		t.Errorf("mode %#o, want a symlink 0777", a.Mode)
	}
	got, err := fs.Readlink(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := guestPath(t, outside)
	if got != want {
		t.Errorf("Readlink = %q, want %q", got, want)
	}
}

func TestAbsoluteSymlinkMapping(t *testing.T) {
	fs, root, outside := junctionRoot(t)
	if err := os.Symlink(filepath.Join(root, "inner"), filepath.Join(root, "abs-in")); err != nil {
		t.Skipf("cannot create a symlink: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "abs-out")); err != nil {
		t.Skipf("cannot create a symlink: %v", err)
	}
	a := lookup(t, fs, fs.Root(), "abs-in")
	if got, err := fs.Readlink(a.ID); err != nil || got != "inner" {
		t.Errorf("absolute symlink into the root: Readlink = %q, %v; want inner", got, err)
	}
	a = lookup(t, fs, fs.Root(), "abs-out")
	want := guestPath(t, outside)
	if got, err := fs.Readlink(a.ID); err != nil || got != want {
		t.Errorf("absolute symlink out of the root: Readlink = %q, %v; want %q", got, err, want)
	}
}

// Removing the junction removes the reparse point only.
func TestUnlinkJunctionKeepsTarget(t *testing.T) {
	fs, root, outside := junctionRoot(t)
	if err := os.WriteFile(filepath.Join(outside, "keep"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	mkJunction(t, filepath.Join(root, "in-j"), filepath.Join(root, "inner"))
	mkJunction(t, filepath.Join(root, "escape-j"), outside)
	for _, n := range []string{"in-j", "escape-j"} {
		if err := fs.Unlink(fs.Root(), n, false); err != nil {
			t.Fatalf("Unlink %s: %v", n, err)
		}
		if _, err := os.Lstat(filepath.Join(root, n)); !os.IsNotExist(err) {
			t.Errorf("%s still exists: %v", n, err)
		}
	}
	for _, p := range []string{filepath.Join(root, "inner", "f"), filepath.Join(outside, "keep")} {
		if b, err := os.ReadFile(p); err != nil || len(b) == 0 {
			t.Errorf("%s was damaged by the unlink: %v", p, err)
		}
	}
}
