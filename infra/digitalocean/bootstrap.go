package digitalocean

import (
	_ "embed"
	"net/netip"
	"strings"

	"github.com/operatorworks/latchlane/internal/hubinputs"
	"github.com/operatorworks/latchlane/internal/overlay"
)

//go:embed cloud-init.yaml.tmpl
var template string

func Bootstrap(i hubinputs.Inputs) (string, netip.Addr, error) {
	prefix, err := i.Validate()
	if err != nil {
		return "", netip.Addr{}, err
	}
	hub := overlay.Hub(prefix)
	replacer := strings.NewReplacer("@SSH_PUBLIC_KEY@", i.SSHPublicKey, "@OVERLAY_CIDR@", i.OverlayCIDR, "@OVERLAY_HUB@", hub.String())
	return replacer.Replace(template), hub, nil
}
