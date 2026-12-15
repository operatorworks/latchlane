package wgconfig

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"testing"

	"github.com/operatorworks/latchlane/internal/overlay"
)

func TestEndpointBoundaries(t *testing.T) {
	base := netip.MustParsePrefix(overlay.Default)
	want := netip.AddrPortFrom(base.Addr().Next(), 51820)
	if got, err := Endpoint(want.String()); err != nil || got != want {
		t.Fatal("unicast endpoint refused or changed")
	}
	invalid := []netip.AddrPort{
		netip.AddrPortFrom(want.Addr(), want.Port()+1),
		netip.AddrPortFrom(netip.IPv6Loopback(), want.Port()),
		netip.AddrPortFrom(netip.IPv4Unspecified(), want.Port()),
	}
	var policy struct{ Admin []string }
	raw, err := os.ReadFile("../netpolicy/reserved.json")
	if err != nil || json.Unmarshal(raw, &policy) != nil {
		t.Fatal("read authoritative ranges")
	}
	// Select zero-network, loopback, link-local, multicast and class E samples
	// from the authoritative ranges; advance off the network boundary as well.
	for _, index := range []int{0, 3, 4, 13, 14} {
		prefix := netip.MustParsePrefix(policy.Admin[index])
		invalid = append(invalid, netip.AddrPortFrom(prefix.Addr().Next(), want.Port()))
	}
	classE := netip.MustParsePrefix(policy.Admin[len(policy.Admin)-1])
	octets := classE.Addr().As4()
	binary.BigEndian.PutUint32(octets[:], binary.BigEndian.Uint32(octets[:])|uint32((uint64(1)<<(32-classE.Bits()))-1))
	broadcast := netip.AddrFrom4(octets)
	invalid = append(invalid, netip.AddrPortFrom(broadcast, want.Port()))
	for _, endpoint := range invalid {
		if _, err := Endpoint(endpoint.String()); err == nil {
			t.Fatal("invalid endpoint accepted")
		}
	}
}
