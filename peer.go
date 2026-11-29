// SPDX-License-Identifier: BSD-3-Clause

package control

import (
	"fmt"
	"net"
	"sync/atomic"

	"github.com/go-authn/peercred"
)

// peerUIDOf asks the kernel who is at the other end of a unix connection
// (go-authn/peercred). It is a seam so that a test can stand in for a system
// that cannot answer. Every failure — a system without peer credentials, a
// connection that is not a unix socket, a lookup error — is an error, never
// a uid.
// It is read by server goroutines while a test swaps it, hence atomic.
var peerLookup atomic.Pointer[func(net.Conn) (uint32, error)]

func init() { setPeerLookup(peercred.UID) }

func setPeerLookup(f func(net.Conn) (uint32, error)) { peerLookup.Store(&f) }

func peerUIDOf(c net.Conn) (uint32, error) { return (*peerLookup.Load())(c) }

// checkServerUID refuses c unless the kernel names its peer and trusted
// accepts that uid. A peer that cannot be read is refused on every system:
// "unknown" is never "trusted".
func checkServerUID(c net.Conn, trusted func(uint32) bool) error {
	uid, err := peerUIDOf(c)
	if err != nil {
		return fmt.Errorf("control: cannot read the uid of the server behind the socket: %w; not sending it anything", err)
	}
	if !trusted(uid) {
		return fmt.Errorf("control: the server behind the socket runs as uid %d, which is neither ours, root's nor ClientConfig.ServerUID; not sending it anything", uid)
	}
	return nil
}

// peerUID is the uid of c's peer, and false when the system cannot say.
func peerUID(c net.Conn) (uint32, bool) {
	uid, err := peerUIDOf(c)
	return uid, err == nil
}
