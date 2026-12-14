// Owners a rootless sandbox's host user namespace cannot hold.
//
// gvisor-windows: a rootless runsc maps only the host user, so fchown to any
// other id fails with EINVAL and the owner would be lost (or, on create, the
// file refused). With the owner_xattr mount option, directfs regular files
// and directories keep such an owner in the host xattr user.gvisor.owner,
// "<uid>:<gid>" in the sentry's ids. The owner statx reports is the default and
// is never stored. Symlinks, fifos, sockets and devices cannot carry user
// xattrs and keep the default. See docs/adr/0041.

package gofer

import (
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

const ownerXattrName = "user.gvisor.owner"

// ownerXattrFor says whether a file of this mode can keep its owner in the xattr.
func (fs *filesystem) ownerXattrFor(mode uint32) bool {
	if !fs.opts.ownerXattr {
		return false
	}
	t := mode & unix.S_IFMT
	return t == unix.S_IFREG || t == unix.S_IFDIR
}

// ownerXattrValue is the xattr value for owner uid:gid (the inverse of readOwnerXattr).
func ownerXattrValue(uid, gid uint32) []byte {
	return []byte(strconv.FormatUint(uint64(uid), 10) + ":" + strconv.FormatUint(uint64(gid), 10))
}

// readOwnerXattr reads the stored owner of fd. An O_PATH fd (EBADF) or any
// other failure reads as "none", which leaves the default owner.
func readOwnerXattr(fd int) (uid, gid uint32, ok bool) {
	var b [64]byte
	n, err := unix.Fgetxattr(fd, ownerXattrName, b[:])
	if err != nil || n <= 0 {
		return 0, 0, false
	}
	us, gs, found := strings.Cut(string(b[:n]), ":")
	u, err1 := strconv.ParseUint(us, 10, 32)
	g, err2 := strconv.ParseUint(gs, 10, 32)
	if !found || err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return uint32(u), uint32(g), true
}

// applyOwnerXattr replaces the owner in stat, taken from fd, by the stored one.
func (fs *filesystem) applyOwnerXattr(fd int, stat *unix.Statx_t) {
	if !fs.ownerXattrFor(uint32(stat.Mode)) {
		return
	}
	if u, g, ok := readOwnerXattr(fd); ok {
		stat.Uid, stat.Gid = u, g
	}
}

// chown is chown(2) on i. Without the option, or for files that cannot carry
// the xattr, it is fchown. Otherwise the owner lives in the xattr only, so a
// partial chown, or one back to the default, stays exact.
func (i *directfsInode) chown(uid auth.KUID, gid auth.KGID) error {
	if !uid.Ok() && !gid.Ok() {
		return nil
	}
	var st unix.Statx_t
	if i.fs.opts.ownerXattr {
		if err := unix.Statx(i.controlFD, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS, &st); err != nil {
			return err
		}
	}
	if !i.fs.ownerXattrFor(uint32(st.Mode)) {
		return fchown(i.controlFD, uid, gid)
	}
	cur := [2]uint32{st.Uid, st.Gid}
	xu, xg, has := readOwnerXattr(i.controlFD)
	if has {
		cur = [2]uint32{xu, xg}
	}
	want := cur
	if uid.Ok() {
		want[0] = uint32(uid)
	}
	if gid.Ok() {
		want[1] = uint32(gid)
	}
	switch {
	case want == [2]uint32{st.Uid, st.Gid}:
		if !has {
			return nil
		}
		if err := unix.Fremovexattr(i.controlFD, ownerXattrName); err != nil && err != unix.ENODATA {
			return err
		}
		return nil
	case want == cur:
		return nil
	}
	return unix.Fsetxattr(i.controlFD, ownerXattrName, ownerXattrValue(want[0], want[1]), 0)
}

// chownCreated gives the new file fd its creator as owner. If the host
// refuses the id (EINVAL), a regular file or directory gets it in the xattr
// and the creation fails if that fails too: a non-root creator's file must
// never end up root's (open(O_CREAT, 04755) would make a root setuid file).
// Other types keep the default owner.
func (fs *filesystem) chownCreated(fd int, uid auth.KUID, gid auth.KGID) error {
	err := fchown(fd, uid, gid)
	if err != unix.EINVAL || !fs.opts.ownerXattr {
		return err
	}
	var st unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS, &st); err != nil {
		return err
	}
	if !fs.ownerXattrFor(uint32(st.Mode)) {
		return nil
	}
	u, g := st.Uid, st.Gid
	if uid.Ok() {
		u = uint32(uid)
	}
	if gid.Ok() {
		g = uint32(gid)
	}
	return unix.Fsetxattr(fd, ownerXattrName, ownerXattrValue(u, g), 0)
}
