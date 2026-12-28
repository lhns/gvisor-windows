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

package proc

// conf/<if>/disable_ipv6 and the IPv6 link-local address generation it
// triggers. Follows Linux net/ipv6/addrconf.c (v6.6): addrconf_disable_ipv6,
// dev_disable_change, addrconf_dev_config, addrconf_addr_gen and
// ipv6_generate_stable_address.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/usermem"
)

// IN6_ADDR_GEN_MODE_* values of addr_gen_mode.
const (
	addrGenModeEUI64         = 0
	addrGenModeNone          = 1
	addrGenModeStablePrivacy = 2
	addrGenModeRandom        = 3
)

// idgenRetries is net.ipv6.idgen_retries.
const idgenRetries = 3

// ipv6DisableFile implements conf/<if>/disable_ipv6. A change of the value
// removes the interface's IPv6 addresses (1) or, on an interface that is up,
// generates its link-local address (0), like dev_disable_change does by
// replaying NETDEV_DOWN or NETDEV_UP.
//
// +stateify savable
type ipv6DisableFile struct {
	kernfs.DynamicBytesFile

	// name is the interface the directory belongs to.
	name string
	val  *atomicbitops.Int32

	// genMode and secret are the addr_gen_mode and stable_secret of the same
	// directory.
	genMode *atomicbitops.Int32
	secret  *ipv6StableSecret
}

var _ vfs.WritableDynamicBytesSource = (*ipv6DisableFile)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *ipv6DisableFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	_, err := fmt.Fprintf(buf, "%d\n", f.val.Load())
	return err
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *ipv6DisableFile) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	v := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, v)
	if err != nil || n == 0 {
		return 0, err
	}
	old := f.val.Swap(v[0])
	if (old != 0) != (v[0] != 0) {
		f.disableChange(ctx, v[0] != 0)
	}
	return n, nil
}

// disableChange applies a change of disable_ipv6 to the interface, in the
// network namespace of the writing task.
func (f *ipv6DisableFile) disableChange(ctx context.Context, disabled bool) {
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return
	}
	stack := t.NetworkNamespace().Stack()
	if stack == nil {
		return
	}
	var idx int32
	var nic inet.Interface
	for i, n := range stack.Interfaces() {
		if n.Name == f.name {
			idx, nic = i, n
			break
		}
	}
	if idx == 0 {
		return
	}

	if disabled {
		// addrconf_ifdown with keep_addr false: every IPv6 address goes, and
		// with it its prefix route.
		for _, a := range stack.InterfaceAddrs()[idx] {
			if a.Family != linux.AF_INET6 {
				continue
			}
			if err := stack.RemoveInterfaceAddr(ctx, idx, a); err != nil {
				log.Warningf("Failed to remove IPv6 address from %s: %v", f.name, err)
			}
		}
		return
	}
	if nic.Flags&linux.IFF_UP == 0 || nic.Flags&linux.IFF_LOOPBACK != 0 {
		return
	}
	addr, ok := f.linkLocal(nic.Addr)
	if !ok {
		return
	}
	err := stack.AddInterfaceAddr(ctx, idx, inet.InterfaceAddr{
		Family:    linux.AF_INET6,
		PrefixLen: 64,
		Addr:      addr[:],
	})
	if err != nil && !linuxerr.Equals(linuxerr.EEXIST, err) {
		log.Warningf("Failed to add IPv6 link-local address to %s: %v", f.name, err)
	}
}

// linkLocal returns the link-local address for hwaddr that addr_gen_mode
// asks for (addrconf_addr_gen).
func (f *ipv6DisableFile) linkLocal(hwaddr []byte) ([16]byte, bool) {
	switch f.genMode.Load() {
	case addrGenModeEUI64:
		if len(hwaddr) != 6 {
			return [16]byte{}, false
		}
		return header.LinkLocalAddr(tcpip.LinkAddress(hwaddr)).As16(), true
	case addrGenModeRandom:
		f.secret.initRandom()
		fallthrough
	case addrGenModeStablePrivacy:
		secret, ok := f.secret.get()
		if !ok {
			return [16]byte{}, false
		}
		return stableLinkLocal(secret)
	}
	return [16]byte{}, false
}

// get returns the secret and whether one was set.
func (f *ipv6StableSecret) get() ([16]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.secret, f.set
}

// initRandom sets a random secret unless one is set (ipv6_gen_mode_random_init).
func (f *ipv6StableSecret) initRandom() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.set {
		return
	}
	if _, err := rand.Read(f.secret[:]); err != nil {
		return
	}
	f.set = true
}

// stableLinkLocal is ipv6_generate_stable_address (RFC 7217) for the fe80::/64
// prefix: the interface identifier is the first 64 bits of one SHA-1
// compression, without padding, of secret, prefix, permanent hardware address
// and DAD counter, laid out as the kernel's packed struct. An identifier that
// is reserved (RFC 5453, RFC 4291 anycast) is retried with the next counter.
//
// The hardware address is dev->perm_addr. Netstack NICs have none, like the
// veth and bridge devices with a random MAC that Sentry NICs stand in for, so
// it is left zero.
func stableLinkLocal(secret [16]byte) ([16]byte, bool) {
	for dad := 0; dad <= idgenRetries; dad++ {
		var blk [64]byte
		copy(blk[0:16], secret[:])
		blk[16], blk[17] = 0xfe, 0x80 // prefix[2]: fe80:0:0:0
		blk[56] = byte(dad)           // after hwaddr[MAX_ADDR_LEN] at 24
		h := sha1Block(&blk)

		addr := [16]byte{0: 0xfe, 1: 0x80}
		// The kernel stores the host-order digest words as they are.
		binary.NativeEndian.PutUint32(addr[8:], h[0])
		binary.NativeEndian.PutUint32(addr[12:], h[1])
		if !reservedInterfaceID(addr) {
			return addr, true
		}
	}
	return [16]byte{}, false
}

// reservedInterfaceID is ipv6_reserved_interfaceid.
func reservedInterfaceID(a [16]byte) bool {
	hi, lo := binary.BigEndian.Uint32(a[8:]), binary.BigEndian.Uint32(a[12:])
	switch {
	case hi == 0 && lo == 0:
		return true
	case hi == 0x02005eff && lo&0xfe000000 == 0xfe000000:
		return true
	case hi == 0xfdffffff && lo&0xffffff80 == 0xffffff80:
		return true
	}
	return false
}

// sha1Block is sha1_transform (lib/sha1.c) from the standard initial state:
// one compression of blk, with no padding or length.
func sha1Block(blk *[64]byte) [5]uint32 {
	var w [80]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(blk[4*i:])
	}
	for i := 16; i < 80; i++ {
		w[i] = bits.RotateLeft32(w[i-3]^w[i-8]^w[i-14]^w[i-16], 1)
	}
	h := [5]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0}
	a, b, c, d, e := h[0], h[1], h[2], h[3], h[4]
	for i := 0; i < 80; i++ {
		var f, k uint32
		switch {
		case i < 20:
			f, k = b&c|^b&d, 0x5a827999
		case i < 40:
			f, k = b^c^d, 0x6ed9eba1
		case i < 60:
			f, k = b&c|b&d|c&d, 0x8f1bbcdc
		default:
			f, k = b^c^d, 0xca62c1d6
		}
		a, b, c, d, e = bits.RotateLeft32(a, 5)+f+e+k+w[i], a, bits.RotateLeft32(b, 30), c, d
	}
	return [5]uint32{h[0] + a, h[1] + b, h[2] + c, h[3] + d, h[4] + e}
}
