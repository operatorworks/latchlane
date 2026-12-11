package digitalocean

import (
	_ "embed"
	"strings"

	"github.com/operatorworks/latchlane/internal/hubinputs"
	"github.com/operatorworks/latchlane/internal/overlay"
)

//go:embed cloud-init.yaml.tmpl
var template string

func Bootstrap(i hubinputs.Inputs) (string, error) {
	if err := i.Validate(); err != nil {
		return "", err
	}
	p, err := overlay.Parse(i.OverlayCIDR)
	if err != nil {
		return "", err
	}
	return strings.NewReplacer("@SSH_PUBLIC_KEY@", i.SSHPublicKey, "@OVERLAY_CIDR@", i.OverlayCIDR, "@OVERLAY_HUB@", overlay.Hub(p).String()).Replace(template), nil
}
