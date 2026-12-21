// gvisor-windows: on Windows the Sentry opens the rootfs folder of the OCI
// bundle and bind-mounted folders itself (ADR 0005); there are no gofers.

//go:build windows

package boot

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/gofer"
)

// RootfsOptionsAnnotation holds the comma-separated folder options of the
// rootfs (see hostFolderOptions).
const RootfsOptionsAnnotation = "dev.gvisor.windows.rootfs-options"

// HostFolderHook, if set, is told of every host folder the engine mounts and its space
// reserve (ADR 0044), as the options are read. The Windows platform keeps its patched-text
// cache on disk out of them (ADR 0067).
var HostFolderHook func(path string, reserve uint64)

// NoteHostFolders reports the rootfs and the bind mounts of spec to HostFolderHook. It
// runs before the Loader (and the platform) is made, so a cache on disk inside one is
// never opened; mounts that come later are reported as they are set up.
func NoteHostFolders(spec *specs.Spec) {
	hostFolderForRoot(spec)
	for i := range spec.Mounts {
		if m := &spec.Mounts[i]; m.Type == "bind" || slices.Contains(m.Options, "bind") || slices.Contains(m.Options, "rbind") {
			hostFolderForMount(m)
		}
	}
}

func hostFolderForRoot(spec *specs.Spec) (gofer.HostFolderOptions, bool) {
	if spec.Root == nil || spec.Root.Path == "" {
		return gofer.HostFolderOptions{}, false
	}
	// A root that is a file is an erofs image, mounted through GoferFDs.
	if fi, err := os.Stat(spec.Root.Path); err == nil && !fi.IsDir() {
		return gofer.HostFolderOptions{}, false
	}
	// The root has no mount options in an OCI spec; this annotation carries
	// them, e.g. "file-mode=0755" for a folder whose files Windows created.
	var opts []string
	if v := spec.Annotations[RootfsOptionsAnnotation]; v != "" {
		opts = strings.Split(v, ",")
	}
	hf := hostFolderOptions(spec.Root.Path, opts)
	// The root of a container is not changed behind the Sentry's back (below the root
	// overlay it is read-only), so trust the Sentry's cache by default: revalidating every
	// walk costs a host open and query per path component (about 130 us), which made
	// every failed lookup of /etc/passwd by busybox tar cost 0.4 ms (docs/results/1i-profile.md).
	// "cache=shared" in the annotation restores the revalidation.
	cacheSet := false
	for _, o := range opts {
		if strings.HasPrefix(o, "cache=") {
			cacheSet = true
		}
	}
	if !cacheSet {
		hf.Exclusive = true
	}
	return hf, true
}

func hostFolderForMount(m *specs.Mount) (gofer.HostFolderOptions, bool) {
	if m.Source == "" {
		return gofer.HostFolderOptions{}, false
	}
	return hostFolderOptions(m.Source, m.Options), true
}

// isHostFolderOption reports whether o is an option of hostFolderOptions.
func isHostFolderOption(o string) bool {
	switch o {
	case "emulate-symlinks", "case-sensitive", "cache=exclusive", "cache=watched", "cache=shared", "park-handles=on", "park-handles=off", "host-atime":
		return true
	}
	for _, p := range []string{"owner=", "file-mode=", "dir-mode=", "reserve="} {
		if strings.HasPrefix(o, p) {
			return true
		}
	}
	return false
}

// hostFolderOptions reads the options of a folder mount: owner=UID:GID (the
// owner of files without stored metadata, default 0:0), emulate-symlinks,
// case-sensitive, cache=watched (trust the change watch, faster, with holes)
// and cache=exclusive. The default revalidates on every use. park-handles=off
// keeps no host handle open between calls (ADR 0036; the default is on).
// reserve=BYTES keeps that much free space for writers with CAP_SYS_RESOURCE
// (ADR 0044; default 0: none). host-atime drops guest atime changes so the
// host keeps its own last-access time (ADR 0055; default: pass-through).
func hostFolderOptions(path string, options []string) gofer.HostFolderOptions {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	hf := gofer.HostFolderOptions{Path: path}
	for _, o := range options {
		switch {
		case strings.HasPrefix(o, "owner="):
			if u, g, ok := strings.Cut(strings.TrimPrefix(o, "owner="), ":"); ok {
				uid, e1 := strconv.ParseUint(u, 10, 32)
				gid, e2 := strconv.ParseUint(g, 10, 32)
				if e1 == nil && e2 == nil {
					hf.UID, hf.GID = uint32(uid), uint32(gid)
				}
			}
		case strings.HasPrefix(o, "file-mode="), strings.HasPrefix(o, "dir-mode="):
			k, v, _ := strings.Cut(o, "=")
			if m, err := strconv.ParseUint(v, 8, 32); err == nil {
				if k == "file-mode" {
					hf.FileMode = uint32(m)
				} else {
					hf.DirMode = uint32(m)
				}
			}
		case strings.HasPrefix(o, "reserve="):
			if n, err := strconv.ParseUint(strings.TrimPrefix(o, "reserve="), 10, 64); err == nil {
				hf.Reserve = n
			} else {
				log.Warningf("ignoring invalid mount option %q", o)
			}
		case o == "emulate-symlinks":
			hf.EmulateSymlinks = true
		case o == "case-sensitive":
			hf.CaseSensitive = true
		case o == "cache=exclusive":
			hf.Exclusive = true
		case o == "cache=watched":
			hf.Watched = true
		case o == "park-handles=off":
			hf.NoParkHandles = true
		case o == "host-atime":
			hf.HostAtime = true
		case o == "park-handles=on":
			hf.NoParkHandles = false
		case o == "cache=shared":
			// the default of a mount; the root asks for it explicitly
		}
	}
	if HostFolderHook != nil {
		HostFolderHook(hf.Path, hf.Reserve)
	}
	return hf
}
