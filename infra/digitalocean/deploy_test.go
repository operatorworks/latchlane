package digitalocean

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/operatorworks/latchlane/internal/hubinputs"
	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

type mocks struct {
	mu        sync.Mutex
	resources map[string]pulumi.MockResourceArgs
	input     hubinputs.Inputs
	sizeCase  string
}

func (m *mocks) Call(args pulumi.MockCallArgs) (resource.PropertyMap, error) {
	if args.Token != "digitalocean:index/getSizes:getSizes" {
		return nil, fmt.Errorf("unexpected mock invoke %s", args.Token)
	}
	want := []any{
		map[string]any{"key": "slug", "values": []any{m.input.Size}},
		map[string]any{"key": "regions", "values": []any{m.input.Region}},
	}
	if !reflect.DeepEqual(args.Args.Mappable()["filters"], want) {
		return nil, fmt.Errorf("size lookup omitted requested slug or region")
	}
	size := map[string]any{
		"slug": "s-1vcpu-2gb", "regions": []string{"nyc3"}, "available": true, "memory": 2048, "priceMonthly": 12,
	}
	sizes := []any{size}
	switch m.sizeCase {
	case "unavailable_size":
		size["available"] = false
	case "undersized":
		size["memory"] = 1024
	case "wrong_region_size":
		size["regions"] = []string{"nyc1"}
	case "empty_size":
		sizes = []any{}
	case "multiple_sizes":
		sizes = append(sizes, size)
	case "lookup_error":
		return nil, fmt.Errorf("synthetic lookup failure")
	}
	return resource.NewPropertyMapFromMap(map[string]any{"sizes": sizes}), nil
}

func (m *mocks) NewResource(args pulumi.MockResourceArgs) (string, resource.PropertyMap, error) {
	if !args.Custom || strings.HasPrefix(args.TypeToken, "pulumi:providers:") {
		return args.Name, args.Inputs, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	name := args.TypeToken + "/" + args.Name
	if _, exists := m.resources[name]; exists {
		return "", nil, fmt.Errorf("duplicate mock resource %s", name)
	}
	m.resources[name] = args
	properties := args.Inputs.Copy()
	id := args.Name
	switch args.TypeToken {
	case "digitalocean:index/sshKey:SshKey":
		properties["fingerprint"] = resource.NewStringProperty("synthetic-fingerprint")
	case "digitalocean:index/droplet:Droplet":
		id = "12345"
		properties["ipv4Address"] = resource.NewStringProperty("192.0.2.10")
	case "digitalocean:index/firewall:Firewall":
		id = "fixture-firewall"
	}
	return id, properties, nil
}

func fixtures(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile("testdata/input-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases map[string]json.RawMessage
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

func capture(i hubinputs.Inputs, sizeCase string) (map[string]pulumi.MockResourceArgs, map[string]string, error) {
	m := &mocks{resources: make(map[string]pulumi.MockResourceArgs), input: i, sizeCase: sizeCase}
	resolved := make(map[string]string)
	err := pulumi.RunErr(func(ctx *pulumi.Context) error {
		outputs, err := Deploy(ctx, i)
		if err != nil {
			return err
		}
		for name, output := range outputs {
			value := output.ApplyT(func(v string) string {
				m.mu.Lock()
				defer m.mu.Unlock()
				resolved[name] = v
				return v
			})
			ctx.Export(name, value)
		}
		return nil
	}, pulumi.WithMocks("latchlane", "fixture", m))
	return m.resources, resolved, err
}

func TestDeployFixtures(t *testing.T) {
	for name, raw := range fixtures(t) {
		t.Run(name, func(t *testing.T) {
			input, err := hubinputs.Decode(bytes.NewReader(raw))
			if strings.HasPrefix(name, "invalid_") {
				if err == nil {
					t.Fatal("accepted invalid fixture")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			resources, outputs, err := capture(input, name)
			if !strings.HasPrefix(name, "parity_") {
				if err == nil || len(resources) != 0 {
					t.Fatal("size guard did not stop registrations")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := 4
			if input.AlertEmail != "" {
				want = 6
			}
			if len(resources) != want || len(outputs) != 5 || outputs["hub_endpoint"] != "192.0.2.10:51820" {
				t.Fatal("unexpected resource or output contract")
			}
			assertDeps(t, resources["digitalocean:index/droplet:Droplet/hub"],
				"digitalocean:index/firewall:Firewall::hub", "digitalocean:index/tag:Tag::hub", "digitalocean:index/sshKey:SshKey::admin")
			assertDeps(t, resources["digitalocean:index/sshKey:SshKey/admin"], "digitalocean:index/tag:Tag::hub")
			assertDeps(t, resources["digitalocean:index/firewall:Firewall/hub"], "digitalocean:index/tag:Tag::hub")
		})
	}
}

func TestSizeLookupFailure(t *testing.T) {
	input, err := hubinputs.Decode(bytes.NewReader(fixtures(t)["parity_no_alerts"]))
	if err != nil {
		t.Fatal(err)
	}
	resources, _, err := capture(input, "lookup_error")
	if err == nil || len(resources) != 0 {
		t.Fatal("failed size lookup did not stop registrations")
	}
}

func assertDeps(t *testing.T, args pulumi.MockResourceArgs, expected ...string) {
	t.Helper()
	deps := args.RegisterRPC.GetDependencies()
	for _, suffix := range expected {
		if !slices.ContainsFunc(deps, func(dep string) bool { return strings.HasSuffix(dep, suffix) }) {
			t.Errorf("%s missing dependency %s: %v", args.TypeToken, suffix, deps)
		}
	}
}
