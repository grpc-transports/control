// SPDX-License-Identifier: BSD-3-Clause

package control

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-authn/peercred"
)

// stubPeerUID makes the peer lookup answer as f does, for one test.
func stubPeerUID(t *testing.T, f func(net.Conn) (uint32, error)) {
	t.Helper()
	old := *peerLookup.Load()
	setPeerLookup(f)
	t.Cleanup(func() { setPeerLookup(old) })
}

// A system whose peer cannot be named (what peercred reports on every
// system but Linux, macOS and FreeBSD) must refuse the server, whatever the
// trust policy: the copy this replaced accepted it.
func TestCheckServerUIDRefusesUnsupportedSystem(t *testing.T) {
	stubPeerUID(t, func(net.Conn) (uint32, error) { return 0, peercred.ErrUnsupported })
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	err := checkServerUID(a, func(uint32) bool { return true })
	if !errors.Is(err, peercred.ErrUnsupported) || !strings.Contains(err.Error(), "cannot read the uid") {
		t.Fatalf("checkServerUID on an unsupported system: %v, want a refusal wrapping ErrUnsupported", err)
	}
	if _, ok := peerUID(a); ok {
		t.Fatal("peerUID reports a uid on an unsupported system")
	}
}

// Dial itself, end to end, with the lookup unable to answer.
func TestDialRefusesWhenPeerLookupFails(t *testing.T) {
	path := filepath.Join(sockDir(t), "admin.sock")
	serve(t, Config{Listen: unixTarget(path)})
	for name, lookupErr := range map[string]error{
		"unsupported": peercred.ErrUnsupported,
		"lookup":      errors.New("getsockopt: boom"),
	} {
		t.Run(name, func(t *testing.T) {
			stubPeerUID(t, func(net.Conn) (uint32, error) { return 0, lookupErr })
			cc, err := Dial(ClientConfig{Target: unixTarget(path)})
			if err != nil {
				t.Fatal(err)
			}
			defer cc.Close()
			if err := healthCheck(t, cc); err == nil || !strings.Contains(err.Error(), "cannot read the uid") {
				t.Fatalf("RPC with an unreadable peer: %v, want a refusal", err)
			}
		})
	}
}

func TestPeerUIDFailures(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, ok := peerUID(a); ok {
		t.Fatal("a pipe has a peer uid")
	}
	if err := checkServerUID(a, func(uint32) bool { return true }); err == nil {
		t.Fatal("a conn without peer credentials was trusted")
	}
}

// A real unix connection: named where the system can say, refused where it
// cannot.
func TestPeerUIDRealSocket(t *testing.T) {
	path := filepath.Join(sockDir(t), "p.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	uid, ok := peerUID(c)
	if isWindows {
		if ok {
			t.Fatalf("Windows has no peer uid for a unix socket, got %d", uid)
		}
		return
	}
	if !ok || int(uid) != os.Getuid() {
		t.Fatalf("peer uid = %d, %v; want %d", uid, ok, os.Getuid())
	}
	c.Close()
	if _, ok := peerUID(c); ok {
		t.Fatal("a closed conn has a peer uid")
	}
}
