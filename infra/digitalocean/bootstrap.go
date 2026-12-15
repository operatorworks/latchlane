package digitalocean

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
	"net/netip"
	"strings"

	"github.com/operatorworks/latchlane/internal/hubinputs"
	"github.com/operatorworks/latchlane/internal/overlay"
)

//go:embed cloud-init.yaml.tmpl
var template string

//go:embed nftables.conf.tmpl
var nftTemplate string

func Bootstrap(i hubinputs.Inputs) (string, netip.Addr, error) {
	prefix, err := i.Validate()
	if err != nil {
		return "", netip.Addr{}, err
	}
	hub := overlay.Hub(prefix)
	policy := strings.NewReplacer("@OVERLAY_CIDR@", i.OverlayCIDR, "@OVERLAY_HUB@", hub.String()).Replace(nftTemplate)
	replacer := strings.NewReplacer("@NFT_POLICY@", strings.ReplaceAll(strings.TrimSuffix(policy, "\n"), "\n", "\n      "), "@NFT_SHA256@", fmt.Sprintf("%x", sha256.Sum256([]byte(policy))), "@SSH_PUBLIC_KEY@", i.SSHPublicKey, "@OVERLAY_CIDR@", i.OverlayCIDR, "@OVERLAY_HUB@", hub.String())
	return replacer.Replace(template), hub, nil
}
