package digitalocean

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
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

//go:embed host/assets.json host/latchlane-* host/latchlane.nft.tmpl host/sudoers-latchlane-admin host/wg0-policy.conf
var hostAssets embed.FS

type hostAsset struct{ Source, Path, Mode string }

func assetFiles(i hubinputs.Inputs, hub string) (string, error) {
	manifest, err := hostAssets.ReadFile("host/assets.json")
	if err != nil {
		return "", err
	}
	var assets []hostAsset
	if err := json.Unmarshal(manifest, &assets); err != nil {
		return "", err
	}
	var out strings.Builder
	for _, asset := range assets {
		raw, err := hostAssets.ReadFile("host/" + asset.Source)
		if err != nil {
			return "", err
		}
		content := strings.NewReplacer("@OVERLAY_CIDR@", i.OverlayCIDR, "@OVERLAY_HUB@", hub).Replace(string(raw))
		fmt.Fprintf(&out, "  - path: %s\n    permissions: '%s'\n    encoding: b64\n    content: %s\n", asset.Path, asset.Mode, base64.StdEncoding.EncodeToString([]byte(content)))
	}
	return strings.TrimSuffix(out.String(), "\n"), nil
}

func Bootstrap(i hubinputs.Inputs) (string, netip.Addr, error) {
	prefix, err := i.Validate()
	if err != nil {
		return "", netip.Addr{}, err
	}
	hub := overlay.Hub(prefix)
	if i.Target == "existing" {
		return "", hub, nil
	}
	files, err := assetFiles(i, hub.String())
	if err != nil {
		return "", hub, err
	}
	policy, err := json.Marshal(map[string]any{"overlay_cidr": i.OverlayCIDR, "interface": "wg0", "port": 51820})
	if err != nil {
		return "", hub, err
	}
	newHostPolicy := strings.NewReplacer("@OVERLAY_CIDR@", i.OverlayCIDR, "@OVERLAY_HUB@", hub.String()).Replace(nftTemplate)
	replacer := strings.NewReplacer("@NFT_POLICY@", strings.ReplaceAll(strings.TrimSuffix(newHostPolicy, "\n"), "\n", "\n      "), "@NFT_SHA256@", fmt.Sprintf("%x", sha256.Sum256([]byte(newHostPolicy))), "@HOST_FILES@", files, "@HUB_POLICY@", string(policy), "@OWNER_SSH_PUBLIC_KEY@", i.OwnerSSHPublicKey, "@SSH_PUBLIC_KEY@", i.SSHPublicKey)
	rendered := replacer.Replace(template)
	if len([]byte(rendered)) >= 60*1024 {
		return "", hub, errors.New("cloud-init exceeds 60 KiB safety limit")
	}
	return rendered, hub, nil
}
