package digitalocean

import (
	"errors"
	"fmt"
	"github.com/operatorworks/latchlane/internal/overlay"
	"math"
	"net/netip"
	"slices"
	"strconv"

	"github.com/operatorworks/latchlane/internal/hubinputs"
	do "github.com/pulumi/pulumi-digitalocean/sdk/v4/go/digitalocean"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

func Deploy(ctx *pulumi.Context, i hubinputs.Inputs) (map[string]pulumi.Output, error) {
	prefix, err := i.Validate()
	if err != nil {
		return nil, err
	}
	if i.Target == "existing" {
		id, _ := strconv.Atoi(i.ExistingDropletID)
		vm, err := do.LookupDroplet(ctx, &do.LookupDropletArgs{Id: &id})
		if err != nil {
			return nil, errors.New("unable to look up existing droplet")
		}
		address, parseErr := netip.ParseAddr(vm.Ipv4Address)
		if vm.Id != id || vm.Status != "active" || parseErr != nil || !address.Is4() || !address.IsGlobalUnicast() || address.IsLoopback() || address.As4()[0] == 0 || address.As4()[0] >= 224 || address.String() != vm.Ipv4Address {
			return nil, errors.New("existing droplet identity, state or public IPv4 is invalid")
		}
		values := map[string]string{"hub_public_ipv4": address.String(), "hub_endpoint": address.String() + ":51820", "droplet_id": strconv.Itoa(vm.Id), "firewall_id": "", "overlay_hub_address": overlay.Hub(prefix).String()}
		outputs := map[string]pulumi.Output{}
		for name, value := range values {
			outputs[name] = pulumi.String(value).ToStringOutput()
		}
		return outputs, nil
	}
	bootstrap, hub, err := Bootstrap(i)
	if err != nil {
		return nil, err
	}
	sizes, err := do.GetSizes(ctx, &do.GetSizesArgs{Filters: []do.GetSizesFilter{
		{Key: "slug", Values: []string{i.Size}},
		{Key: "regions", Values: []string{i.Region}},
	}})
	if err != nil {
		return nil, errors.New("unable to verify Droplet size and price")
	}
	if len(sizes.Sizes) != 1 {
		return nil, errors.New("expected exactly one matching Droplet size")
	}
	size := sizes.Sizes[0]
	if size.Slug != i.Size || !slices.Contains(size.Regions, i.Region) || !size.Available || size.Memory < 2048 {
		return nil, errors.New("requested Droplet size is unavailable or below 2048 MiB")
	}
	if math.IsNaN(size.PriceMonthly) || size.PriceMonthly <= 0 || size.PriceMonthly > float64(i.MaxMonthlyUSD) {
		return nil, errors.New("droplet price outside approved budget")
	}
	tag, err := do.NewTag(ctx, "hub", &do.TagArgs{Name: pulumi.String(i.Name)})
	if err != nil {
		return nil, err
	}
	key, err := do.NewSshKey(ctx, "admin", &do.SshKeyArgs{Name: pulumi.String(i.Name + "-admin"), PublicKey: pulumi.String(i.OwnerSSHPublicKey)}, pulumi.DependsOn([]pulumi.Resource{tag}))
	if err != nil {
		return nil, err
	}
	public := pulumi.ToStringArray([]string{"0.0.0.0/0"})
	tags := pulumi.StringArray{tag.Name}
	firewall, err := do.NewFirewall(ctx, "hub", &do.FirewallArgs{
		Name: pulumi.String(i.Name), Tags: tags,
		InboundRules: do.FirewallInboundRuleArray{
			&do.FirewallInboundRuleArgs{Protocol: pulumi.String("udp"), PortRange: pulumi.String("51820"), SourceAddresses: public},
			&do.FirewallInboundRuleArgs{Protocol: pulumi.String("tcp"), PortRange: pulumi.String("22"), SourceAddresses: pulumi.ToStringArray(i.AdminCIDRs)},
		},
		OutboundRules: do.FirewallOutboundRuleArray{
			&do.FirewallOutboundRuleArgs{Protocol: pulumi.String("tcp"), PortRange: pulumi.String("1-65535"), DestinationAddresses: public},
			&do.FirewallOutboundRuleArgs{Protocol: pulumi.String("udp"), PortRange: pulumi.String("1-65535"), DestinationAddresses: public},
			&do.FirewallOutboundRuleArgs{Protocol: pulumi.String("icmp"), DestinationAddresses: public},
		},
	})
	if err != nil {
		return nil, err
	}
	vm, err := do.NewDroplet(ctx, "hub", &do.DropletArgs{
		Name: pulumi.String(i.Name), Region: pulumi.String(i.Region), Size: pulumi.String(i.Size),
		Image: pulumi.String("ubuntu-24-04-x64"), Ipv6: pulumi.Bool(false), Monitoring: pulumi.Bool(true), PublicNetworking: pulumi.Bool(true), Backups: pulumi.Bool(false),
		Tags: append(pulumi.StringArray{tag.Name}, pulumi.ToStringArray(i.ExtraTags)...), SshKeys: pulumi.StringArray{key.Fingerprint}, UserData: pulumi.String(bootstrap),
	}, pulumi.DependsOn([]pulumi.Resource{firewall}))
	if err != nil {
		return nil, err
	}
	if i.AlertEmail != "" {
		for _, metric := range []string{"memory", "disk"} {
			_, err := do.NewMonitorAlert(ctx, metric, &do.MonitorAlertArgs{
				Description: pulumi.String(fmt.Sprintf("Latchlane %s usage above 85%%", metric)),
				Type:        pulumi.String("v1/insights/droplet/" + metric + "_utilization_percent"),
				Compare:     pulumi.String("GreaterThan"), Value: pulumi.Float64(85), Window: pulumi.String("5m"),
				Enabled: pulumi.Bool(true), Tags: tags,
				Alerts: &do.MonitorAlertAlertsArgs{Emails: pulumi.ToStringArray([]string{i.AlertEmail})},
			})
			if err != nil {
				return nil, err
			}
		}
	}
	return map[string]pulumi.Output{
		"hub_public_ipv4":     vm.Ipv4Address,
		"hub_endpoint":        pulumi.Sprintf("%s:51820", vm.Ipv4Address),
		"droplet_id":          vm.ID().ToStringOutput(),
		"firewall_id":         firewall.ID().ToStringOutput(),
		"overlay_hub_address": pulumi.String(hub.String()).ToStringOutput(),
	}, nil
}
