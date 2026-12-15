package digitalocean

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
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
	mu          sync.Mutex
	resources   map[string]pulumi.MockResourceArgs
	input       hubinputs.Inputs
	sizes       []map[string]any
	lookupError bool
	calls       []pulumi.MockCallArgs
	droplet     map[string]any
}

func (m *mocks) Call(args pulumi.MockCallArgs) (resource.PropertyMap, error) {
	m.mu.Lock()
	m.calls = append(m.calls, args)
	m.mu.Unlock()
	if args.Token == "digitalocean:index/getDroplet:getDroplet" {
		if args.Args.Mappable()["id"] != float64(12345) || len(args.Args) != 1 {
			return nil, fmt.Errorf("lookup must use ID only")
		}
		if m.lookupError {
			return nil, fmt.Errorf("synthetic credential-bearing diagnostic")
		}
		return resource.NewPropertyMapFromMap(m.droplet), nil
	}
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
	if m.lookupError {
		return nil, fmt.Errorf("synthetic lookup failure")
	}
	return resource.NewPropertyMapFromMap(map[string]any{"sizes": m.sizes}), nil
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
	var baseline map[string]json.RawMessage
	if err := json.Unmarshal(cases["parity_no_alerts"], &baseline); err != nil {
		t.Fatal(err)
	}
	for name, raw := range cases {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		merged := fields
		if name != "parity_defaults" {
			merged = maps.Clone(baseline)
			maps.Copy(merged, fields)
		}
		encoded, err := json.Marshal(merged)
		if err != nil {
			t.Fatal(err)
		}
		cases[name] = encoded
	}
	return cases
}

func capture(t *testing.T, i hubinputs.Inputs, sizeCase string) (map[string]pulumi.MockResourceArgs, map[string]string, error) {
	t.Helper()
	raw, err := os.ReadFile("testdata/size-responses.json")
	if err != nil {
		t.Fatal(err)
	}
	var responses map[string][]map[string]any
	if err := json.Unmarshal(raw, &responses); err != nil {
		t.Fatal(err)
	}
	if len(responses["default"]) != 1 {
		t.Fatal("expected one default mock size")
	}
	overrides, exists := responses[sizeCase]
	if !exists {
		overrides = []map[string]any{{}}
	}
	sizes := make([]map[string]any, 0, len(overrides))
	for _, fields := range overrides {
		size := maps.Clone(responses["default"][0])
		size["slug"], size["regions"] = i.Size, []string{i.Region}
		maps.Copy(size, fields)
		size["priceMonthly"] = size["price_monthly"]
		delete(size, "price_monthly")
		sizes = append(sizes, size)
	}
	droplet := dropletResponse(t, sizeCase)
	m := &mocks{droplet: droplet, resources: make(map[string]pulumi.MockResourceArgs), input: i, sizes: sizes, lookupError: sizeCase == "lookup_error"}
	resolved := make(map[string]string)
	err = pulumi.RunErr(func(ctx *pulumi.Context) error {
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
	if i.Target == "existing" && err == nil && (len(m.calls) != 1 || m.calls[0].Token != "digitalocean:index/getDroplet:getDroplet") {
		t.Fatal("existing mode requires exactly one ID lookup")
	}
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
			resources, outputs, err := capture(t, input, name)
			if !strings.HasPrefix(name, "parity_") {
				if err == nil || len(resources) != 0 {
					t.Fatal("size guard did not stop registrations")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if input.Target == "existing" {
				if len(resources) != 0 || len(outputs) != 5 || outputs["firewall_id"] != "" || outputs["droplet_id"] != input.ExistingDropletID {
					t.Fatal("existing resource/output contract")
				}
				return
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
	resources, _, err := capture(t, input, "lookup_error")
	if err == nil || len(resources) != 0 {
		t.Fatal("failed size lookup did not stop registrations")
	}
	if strings.Contains(err.Error(), "synthetic lookup failure") {
		t.Fatal("public lookup error exposed unsafe provider canary")
	}
	lookup := err.Error()
	input.MaxMonthlyUSD = 1
	resources, _, budgetErr := capture(t, input, "default")
	if budgetErr == nil || len(resources) != 0 {
		t.Fatal("budget failure did not stop registrations")
	}
	if lookup == budgetErr.Error() || strings.Contains(strings.ToLower(lookup), "budget") {
		t.Fatal("lookup failure collapsed into budget diagnostic")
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

func dropletResponse(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("testdata/droplet-responses.json")
	if err != nil {
		t.Fatal(err)
	}
	var responses map[string]map[string]any
	if err := json.Unmarshal(raw, &responses); err != nil {
		t.Fatal(err)
	}
	result := maps.Clone(responses["default"])
	maps.Copy(result, responses[name])
	if octets, ok := result["ipv4_octets"].([]any); ok {
		parts := make([]string, len(octets))
		for index, octet := range octets {
			parts[index] = fmt.Sprint(octet)
		}
		result["ipv4_address"] = strings.Join(parts, ".")
		delete(result, "ipv4_octets")
	}
	result["ipv4Address"] = result["ipv4_address"]
	delete(result, "ipv4_address")
	return result
}

func TestExistingLookupFailures(t *testing.T) {
	input, err := hubinputs.Decode(bytes.NewReader(fixtures(t)["parity_existing"]))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lookup_error", "inactive", "missing_ipv4", "id_mismatch", "multicast", "loopback", "zero_first", "reserved_first"} {
		t.Run(name, func(t *testing.T) {
			resources, _, err := capture(t, input, name)
			if err == nil || len(resources) != 0 || strings.Contains(err.Error(), "credential-bearing") {
				t.Fatal("lookup failure not safely rejected")
			}
		})
	}
}
