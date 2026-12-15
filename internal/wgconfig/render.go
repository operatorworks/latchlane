package wgconfig

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/operatorworks/latchlane/internal/overlay"
	"github.com/operatorworks/latchlane/internal/state"
)

func Endpoint(value string) (netip.AddrPort, error) {
	endpoint, err := netip.ParseAddrPort(value)
	ip := endpoint.Addr()
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.As4()[0] == 0 || ip.As4()[0] >= 240 || endpoint.Port() != 51820 {
		return netip.AddrPort{}, errors.New("endpoint must be a unicast IPv4 address on port 51820")
	}
	return endpoint, nil
}

func Hub(n *state.Network) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s/%d\nListenPort = 51820\n", n.Hub.Private, overlay.Hub(n.CIDR), n.CIDR.Bits())
	peers := slices.Clone(n.Peers)
	slices.SortFunc(peers, func(a, b state.Peer) int { return a.Address.Compare(b.Address) })
	for _, peer := range peers {
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n", peer.Key.Public, peer.Address)
	}
	return b.Bytes()
}

func Peer(n *state.Network, p state.Peer, endpoint netip.AddrPort) []byte {
	return fmt.Appendf(nil, "[Interface]\nPrivateKey = %s\nAddress = %s/32\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n", p.Key.Private, p.Address, n.Hub.Public, endpoint, n.CIDR)
}
