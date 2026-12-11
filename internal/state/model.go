package state

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"github.com/operatorworks/latchlane/internal/overlay"
)

type PrivateKey string
type PublicKey string

type KeyPair struct {
	Private PrivateKey `json:"private"`
	Public  PublicKey  `json:"public"`
}

func publicKey(raw []byte) (PublicKey, error) {
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return PublicKey(base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())), nil
}

func Generate() (KeyPair, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return KeyPair{}, err
	}
	raw[0] &= 248
	raw[31] = (raw[31] & 127) | 64
	public, err := publicKey(raw)
	return KeyPair{PrivateKey(base64.StdEncoding.EncodeToString(raw)), public}, err
}

func (k KeyPair) valid() bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(string(k.Private))
	if err != nil || base64.StdEncoding.EncodeToString(raw) != string(k.Private) {
		return false
	}
	public, err := publicKey(raw)
	return err == nil && public == k.Public
}

type Lease struct {
	Name    string     `json:"name"`
	Address netip.Addr `json:"address"`
}

type Peer struct {
	Lease
	Key KeyPair `json:"key"`
}

type Network struct {
	CIDR     netip.Prefix `json:"overlay_cidr"`
	Revision uint64       `json:"revision"`
	Hub      KeyPair      `json:"hub"`
	Peers    []Peer       `json:"peers"`
	Retired  []Lease      `json:"retired"`
}

type State struct {
	Version     int       `json:"schema_version"`
	Tier        string    `json:"tier"`
	IaC         string    `json:"iac"`
	Initialized time.Time `json:"initialized_at"`
	Network     *Network  `json:"network,omitempty"`
}

var namePattern = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,14}$")

func ValidName(name string) bool { return namePattern.MatchString(name) }
func ValidTier(tier string) bool {
	return slices.Contains([]string{"solo", "family", "team", "company"}, tier)
}
func ValidIaC(tool string) bool { return tool == "terraform" || tool == "pulumi" }

func (s State) valid() bool {
	if s.Version != 1 || !ValidTier(s.Tier) || !ValidIaC(s.IaC) || s.Initialized.IsZero() {
		return false
	}
	n := s.Network
	if s.Tier != "solo" {
		return n == nil
	}
	if n == nil || !n.Hub.valid() || n.Revision != 1+uint64(len(n.Peers))+2*uint64(len(n.Retired)) {
		return false
	}
	if _, err := overlay.Parse(n.CIDR.String()); err != nil {
		return false
	}
	names := make(map[string]bool)
	addresses := make(map[netip.Addr]bool)
	keys := map[PublicKey]bool{n.Hub.Public: true}
	allowed := overlay.Spokes(n.CIDR)
	addLease := func(l Lease) bool {
		if !ValidName(l.Name) || names[l.Name] || addresses[l.Address] || !slices.Contains(allowed, l.Address) {
			return false
		}
		names[l.Name], addresses[l.Address] = true, true
		return true
	}
	for _, p := range n.Peers {
		if !addLease(p.Lease) || !p.Key.valid() || keys[p.Key.Public] {
			return false
		}
		keys[p.Key.Public] = true
	}
	for _, l := range n.Retired {
		if !addLease(l) {
			return false
		}
	}
	return true
}

func (n *Network) Add(name string) (Peer, error) {
	taken := make(map[netip.Addr]bool)
	for _, p := range n.Peers {
		taken[p.Address] = true
	}
	for _, p := range n.Retired {
		taken[p.Address] = true
	}
	for _, addr := range overlay.Spokes(n.CIDR) {
		if taken[addr] {
			continue
		}
		key, err := Generate()
		if err != nil {
			return Peer{}, err
		}
		peer := Peer{Lease{name, addr}, key}
		n.Peers = append(n.Peers, peer)
		n.Revision++
		return peer, nil
	}
	return Peer{}, errors.New("overlay has no remaining peer addresses")
}
