package overlay

import (
	"errors"
	"net"
	"net/netip"
	"sort"

	"github.com/operatorworks/latchlane/internal/netpolicy"
)

const Default = "10.231.77.0/24"

func Parse(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() || p != p.Masked() || p.String() != s ||
		!p.Addr().IsPrivate() || p.Bits() < 24 || p.Bits() > 29 || netpolicy.Denied("overlay", p) {
		return netip.Prefix{}, errors.New("overlay must be a canonical private IPv4 /24 to /29 outside reserved ranges")
	}
	return p, nil
}

func Hub(p netip.Prefix) netip.Addr { return p.Addr().Next() }

func Spokes(p netip.Prefix) []netip.Addr {
	var addresses []netip.Addr
	for ip := Hub(p).Next(); p.Contains(ip.Next()); ip = ip.Next() {
		addresses = append(addresses, ip)
	}
	return addresses
}

func Warnings(p netip.Prefix) []string {
	warnings := []string{"Check routing tables, VPN routes and the target VPC for overlay overlap."}
	ips, err := net.InterfaceAddrs()
	if err != nil {
		return append(warnings, "Local interface overlap check incomplete.")
	}
	for _, ip := range ips {
		if route, err := netip.ParsePrefix(ip.String()); err == nil && route.Overlaps(p) {
			warnings = append(warnings, "Overlay overlaps local interface prefix "+route.String())
		}
	}
	sort.Strings(warnings)
	return warnings
}
