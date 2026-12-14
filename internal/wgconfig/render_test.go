package wgconfig

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/operatorworks/latchlane/internal/overlay"
	"github.com/operatorworks/latchlane/internal/state"
)

func TestHubEnrollmentRetirement(t *testing.T) {
	cidr, err := overlay.Parse(overlay.Default)
	if err != nil {
		t.Fatal("invalid default overlay")
	}
	hub, err := state.Generate()
	if err != nil {
		t.Fatal("key generation failed")
	}
	n := &state.Network{CIDR: cidr, Hub: hub}
	for _, name := range []string{"first", "middle", "last"} {
		if _, err := n.Add(name); err != nil {
			t.Fatal("enrollment failed")
		}
	}
	retired := n.Peers[1]
	if changed, err := n.Retire(retired.Name); err != nil || !changed {
		t.Fatal("retirement failed")
	}
	next, err := n.Add("next")
	if err != nil || next.Address == retired.Address {
		t.Fatal("retired lease reused")
	}
	slices.Reverse(n.Peers) // Require rendering to sort a copy of deliberately shuffled input.
	original := slices.Clone(n.Peers)
	check := func() {
		t.Helper()
		sections := strings.Split(string(Hub(n)), "\n[Peer]\n")
		header := sections[0]
		if !strings.Contains(header, "\nAddress = "+netip.PrefixFrom(overlay.Hub(cidr), cidr.Bits()).String()+"\n") || !strings.Contains(header, "\nListenPort = "+strconv.Itoa(51820)+"\n") {
			t.Fatal("incorrect hub address, mask or listening port")
		}
		if len(sections)-1 != len(n.Peers) {
			t.Fatal("incorrect active peer count")
		}
		expected := make(map[string]netip.Addr)
		for _, p := range n.Peers {
			expected[string(p.Key.Public)] = p.Address
		}
		var previous netip.Addr
		for _, section := range sections[1:] {
			fields := make(map[string]string)
			for _, line := range strings.Split(strings.TrimSpace(section), "\n") {
				key, value, ok := strings.Cut(line, " = ")
				if !ok || fields[key] != "" {
					t.Fatal("invalid peer field")
				}
				fields[key] = value
			}
			address, ok := expected[fields["PublicKey"]]
			if !ok || len(fields) != 2 {
				t.Fatal("unexpected peer identity or fields")
			}
			route, err := netip.ParsePrefix(fields["AllowedIPs"])
			if err != nil || route.Addr() != address || route.Bits() != address.BitLen() {
				t.Fatal("peer route is not its host-only lease")
			}
			if previous.IsValid() && previous.Compare(address) >= 0 {
				t.Fatal("peers not sorted by lease")
			}
			previous = address
			delete(expected, fields["PublicKey"])
		}
		if len(expected) != 0 || strings.Contains(string(Hub(n)), string(retired.Key.Public)) {
			t.Fatal("active peer missing or retired peer included")
		}
	}
	check()
	if !slices.Equal(n.Peers, original) {
		t.Fatal("render reordered caller peers")
	}
	for _, p := range original {
		if _, err := n.Retire(p.Name); err != nil {
			t.Fatal("retirement failed")
		}
	}
	check()
}
