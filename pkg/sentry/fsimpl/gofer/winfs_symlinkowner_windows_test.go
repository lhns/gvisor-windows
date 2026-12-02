// gvisor-windows: lchown of symlinks through the VFS layer (results 3j).

//go:build windows

package gofer

import (
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// fchownat(AT_SYMLINK_NOFOLLOW) of a dangling or live symlink changes the
// link's own owner, which a fresh mount of the folder still shows; the target
// is untouched. An image unpacker does that for every symlink of a layer
// ("lchown .../bin/claude: no such file or directory").
func TestVFSSymlinkOwner(t *testing.T) {
	for _, mode := range []struct {
		name string
		hf   HostFolderOptions
	}{
		{"shared", HostFolderOptions{}},
		{"watched", HostFolderOptions{Watched: true, CaseSensitive: true}},
		{"shared-emulated", HostFolderOptions{EmulateSymlinks: true}},
		{"watched-emulated", HostFolderOptions{Watched: true, EmulateSymlinks: true}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			e := newEnv(t, mode.hf)
			e.write("/target", "x", 0o640)
			for _, target := range []string{"missing", "target", "../lib/node_modules/x/cli.js", "/abs/missing"} {
				name := fmt.Sprintf("/l%d", len(target))
				e.must("symlink", e.v.SymlinkAt(e.ctx, e.creds, e.pop(name), target))
				// The path operation does not follow the final link (lchown).
				if err := e.v.SetStatAt(e.ctx, e.creds, e.pop(name), &vfs.SetStatOptions{Stat: linux.Statx{
					Mask: linux.STATX_UID | linux.STATX_GID, UID: 1000, GID: 1000,
				}}); err != nil {
					t.Errorf("lchown %s -> %s: %v", name, target, err)
					continue
				}
				if st, err := e.stat(name); err != nil || st.Mode&linux.S_IFMT != linux.S_IFLNK || st.UID != 1000 || st.GID != 1000 {
					t.Errorf("lstat %s -> %s: mode %#o owner %d:%d, %v; want a link owned by 1000:1000", name, target, st.Mode, st.UID, st.GID, err)
				}
			}
			// What is stored, not what the mount cached.
			hf := mode.hf
			hf.Path = e.dir
			e2 := newEnv(t, hf)
			for _, target := range []string{"missing", "target", "../lib/node_modules/x/cli.js", "/abs/missing"} {
				name := fmt.Sprintf("/l%d", len(target))
				if st, err := e2.stat(name); err != nil || st.UID != 1000 || st.GID != 1000 {
					t.Errorf("fresh mount: lstat %s -> %s: owner %d:%d, %v", name, target, st.UID, st.GID, err)
				}
				if got, err := e2.v.ReadlinkAt(e2.ctx, e2.creds, e2.pop(name)); err != nil || got != target {
					t.Errorf("fresh mount: readlink %s = %q, %v", name, got, err)
				}
			}
			if st, err := e2.stat("/target"); err != nil || st.Mode != linux.S_IFREG|0o640 || st.UID != 0 || st.GID != 0 {
				t.Errorf("target after lchown of links to it: mode %#o owner %d:%d, %v", st.Mode, st.UID, st.GID, err)
			}
		})
	}
}
