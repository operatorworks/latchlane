package overlay

import (
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestParseBoundaries(t *testing.T) {
	base := netip.MustParsePrefix(Default)
	for _, bits := range []int{24, 29, 23, 30} {
		want := netip.PrefixFrom(base.Addr(), bits).Masked()
		got, err := Parse(want.String())
		if bits == 24 || bits == 29 {
			if err != nil || got != want {
				t.Fatal("accepted boundary prefix changed or refused")
			}
		} else if err == nil {
			t.Fatal("out-of-range prefix accepted")
		}
	}
	var policy struct{ Overlay, Admin []string }
	raw, err := os.ReadFile("../netpolicy/reserved.json")
	if err != nil || json.Unmarshal(raw, &policy) != nil {
		t.Fatal("read authoritative ranges")
	}
	invalid := []string{
		netip.PrefixFrom(base.Addr().Next(), base.Bits()).String(),
		strings.Replace(Default, "/", "/0", 1),
	}
	for _, entry := range policy.Overlay {
		prefix := netip.MustParsePrefix(entry)
		invalid = append(invalid, netip.PrefixFrom(prefix.Addr(), 24).String())
	}
	// The policy's documentation range supplies a nonprivate prefix.
	for _, entry := range policy.Admin {
		prefix := netip.MustParsePrefix(entry)
		if !prefix.Addr().IsPrivate() {
			invalid = append(invalid, netip.PrefixFrom(prefix.Addr(), 24).String())
		}
	}
	for _, value := range invalid {
		if _, err := Parse(value); err == nil {
			t.Fatal("invalid overlay prefix accepted")
		}
	}
}
