// gvisor-windows: the third inode implementation, see docs/adr/0005 and 0007.

package gofer

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/pipe"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// HostFolderOptions, passed as vfs.GetFilesystemOptions.InternalData, makes
// the filesystem serve a folder of the host directly, with no gofer process
// and no file protocol. Only the Windows backend implements it.
type HostFolderOptions struct {
	// Path is the folder.
	Path string

	// UID and GID own files that have no stored owner (default 0:0).
	UID, GID uint32

	// FileMode and DirMode are the permission bits of files and directories
	// without a stored mode (default 0644 and 0755).
	FileMode, DirMode uint32

	// EmulateSymlinks stores all symlinks in the metadata stream, never as
	// native symlinks.
	EmulateSymlinks bool

	// CaseSensitive makes directories created through the mount case
	// sensitive (needs Windows 10 1803 or later).
	CaseSensitive bool

	// Reserve is the number of bytes of free space kept for writers with
	// CAP_SYS_RESOURCE (mount option reserve=, ADR 0044). 0: none.
	Reserve uint64

	// NoParkHandles keeps no host handle open between calls (mount option
	// park-handles=off, ADR 0036).
	NoParkHandles bool

	// HostAtime keeps the host's own last-access time: a guest atime change
	// is accepted and not written (mount option host-atime, ADR 0055).
	HostAtime bool

	// Exclusive says that nothing else changes the folder while it is
	// mounted, so cached state is never revalidated. The default is to
	// revalidate, as Windows programs edit the folder.
	Exclusive bool

	// NoWatch turns off the watch for changes made from outside. Without
	// the watch, cached state is revalidated on every use.
	NoWatch bool

	// Watched trusts the cache between change events of the watch: cached
	// dentries, attributes, listings and file data stay until an event drops
	// them (write-through). It is much faster for stat walks but has known
	// holes: an event that is lost or late leaves stale state until the next
	// one, and a Windows write that keeps size and time is missed. On overflow
	// or failure of the watch the whole cache is dropped, and after a failure
	// the mount goes back to revalidating. The default is to revalidate on
	// every use (the same convention as remote-docker's ADR 0042).
	Watched bool
}

// hostInode is implemented by the inode type of the host-folder backend. It
// is the same operation set as lisafsInode and directfsInode; inode_impl.go
// dispatches to it from its type switches.
type hostInode interface {
	hostReadHandleOK() bool
	hostWriteHandleOK() bool
	hostReadHandle() handle
	hostWriteHandle() handle
	hostOpenHandle(flags uint32) (handle, error)
	hostUpdateHandles(readable, writable bool)
	hostUpdateMetadataLocked() error
	hostChmod(mode uint16) error
	hostSetStatLocked(stat *linux.Statx) (failureMask uint32, failureErr error)
	hostDestroy()
	hostGetChild(name string) (*dentry, error)
	hostListXattr(size uint64) ([]string, error)
	hostGetXattr(name string, size uint64) (string, error)
	hostSetXattr(opts *vfs.SetXattrOptions) error
	hostRemoveXattr(name string) error
	hostMknod(name string, creds *auth.Credentials, opts *vfs.MknodOptions) (*dentry, error)
	hostLink(target *dentry, name string) (*dentry, error)
	hostMkdir(name string, mode linux.FileMode, uid auth.KUID, gid auth.KGID, createDentry bool) (*dentry, error)
	hostSymlink(name, target string, creds *auth.Credentials) (*dentry, error)
	hostOpenCreate(name string, accessFlags uint32, mode linux.FileMode, uid auth.KUID, gid auth.KGID, createDentry bool) (*dentry, handle, error)
	hostGetDirentsLocked(recordDirent func(name string, key inoKey, dType uint8)) error
	hostReadlink() (string, error)
	hostUnlink(name string, flags uint32) error
	hostRename(oldName string, newParent *dentry, newName string, flags uint32) error
	hostStatfs() (linux.Statfs, error)
	hostAllocate(mode, offset, length uint64) error
	hostDoRevalidation(ctx context.Context, vfsObj *vfs.VirtualFilesystem, state *revalidateState, ds **[]*dentry) error
}

// hostFifo is implemented by host-folder inodes that share the in-Sentry pipe
// of an emulated FIFO between all mounts of the same file.
type hostFifo interface {
	hostFifoPipe() *pipe.VFSPipe
}

// hostHandle is the I/O side of a handle of the host-folder backend. Each
// call reaches the file through a short-lived host handle.
type hostHandle interface {
	ReadAt(p []byte, off int64) (int, error)
	WriteAt(p []byte, off int64) (int, error)
	Sync() error
	SyncData() error
	Allocate(mode, offset, length uint64) error
}
