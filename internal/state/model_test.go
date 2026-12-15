package state

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/operatorworks/latchlane/internal/overlay"
)

func TestPeerLeaseLifecycle(t *testing.T) {
	n := Network{CIDR: netip.MustParsePrefix("10.231.77.0/29"), Revision: 1}
	phone, err := n.Add("phone")
	if err != nil || phone.Address.String() != "10.231.77.2" || n.Revision != 2 {
		t.Fatal("first peer did not receive the first spoke lease")
	}
	if _, err := n.Add("phone"); !errors.Is(err, ErrDuplicatePeer) || n.Revision != 2 {
		t.Fatal("duplicate registration changed the network")
	}
	if changed, err := n.Retire("phone"); err != nil || !changed || n.Revision != 3 {
		t.Fatal("retirement did not advance the revision")
	}
	if changed, err := n.Retire("phone"); err != nil || changed || n.Revision != 3 {
		t.Fatal("repeated retirement changed the network")
	}
	if _, err := n.Add("phone"); !errors.Is(err, ErrDuplicatePeer) {
		t.Fatal("retired name became available")
	}
	for _, name := range []string{"one", "two", "three", "four"} {
		if peer, err := n.Add(name); err != nil || peer.Address == phone.Address {
			t.Fatal("allocation did not preserve the retired lease")
		}
	}
	if _, err := n.Add("extra"); !errors.Is(err, ErrNoPeerAddress) || n.Revision != 7 {
		t.Fatal("exhaustion changed the network")
	}
}

func TestIssuedLeasePrefix(t *testing.T) {
	for _, retired := range [][]string{nil, {"one"}, {"three", "one"}, {"one", "two", "three", "four"}} {
		prefix, err := overlay.Parse(overlay.Default)
		if err != nil {
			t.Fatal("parse fixture overlay")
		}
		hub, err := Generate()
		if err != nil {
			t.Fatal("generate fixture identity")
		}
		n := &Network{CIDR: prefix, Revision: 1, Hub: hub}
		s := State{Version: 1, Tier: "solo", IaC: "terraform", Initialized: time.Now(), Network: n}
		for _, name := range []string{"one", "two", "three", "four"} {
			if _, err := n.Add(name); err != nil || !s.valid() {
				t.Fatal("valid allocation rejected")
			}
			if slices.Contains(retired, name) {
				if _, err := n.Retire(name); err != nil || !s.valid() {
					t.Fatal("valid mixed retirement and allocation rejected")
				}
			}
		}
		slices.Reverse(n.Peers)
		slices.Reverse(n.Retired)
		if !s.valid() {
			t.Fatal("unordered contiguous leases rejected")
		}
		// Move one issued address above the prefix while retaining valid keys,
		// uniqueness, membership and the exact lifecycle revision.
		if len(n.Peers) > 0 {
			n.Peers[0].Address = overlay.Spokes(prefix)[4]
		} else {
			n.Retired[0].Address = overlay.Spokes(prefix)[4]
		}
		if s.valid() {
			t.Fatal("issued lease gap accepted")
		}
	}
}

func TestPrivateKeyIdentity(t *testing.T) {
	for _, nonzero := range []bool{false, true} {
		raw := make([]byte, 32)
		if nonzero {
			raw[0] = 1 // Nonzero, deliberately not pre-clamped.
		}
		public, err := publicKey(raw)
		if err != nil {
			t.Fatal("derive synthetic public key")
		}
		pair := KeyPair{PrivateKey(base64.StdEncoding.EncodeToString(raw)), public}
		if pair.valid() != nonzero {
			t.Fatal("incorrect WireGuard identity validation")
		}
	}
	pair, err := Generate()
	if err != nil || !pair.valid() {
		t.Fatal("generated identity rejected")
	}
}
