package digitalocean

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/operatorworks/latchlane/internal/hubinputs"
	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"
)

type planChange[T any] struct {
	After          T               `json:"after"`
	AfterSensitive json.RawMessage `json:"after_sensitive"`
}

type plannedResource struct {
	Mode   string
	Type   string
	Change planChange[map[string]any]
}

type planEvent struct {
	Run   string `json:"@testrun"`
	State *struct {
		Root struct {
			Resources []struct {
				Mode, Type, Address string
				Values              map[string]any
			} `json:"resources"`
		} `json:"root_module"`
		Outputs map[string]struct {
			Value string
			Type  string
		}
	} `json:"test_state"`
	Plan *struct {
		Resources []plannedResource             `json:"resource_changes"`
		Outputs   map[string]planChange[string] `json:"output_changes"`
	} `json:"test_plan"`
}

var parityFields = map[string][]string{
	"tag":           {"name"},
	"ssh_key":       {"name", "public_key"},
	"firewall":      {"name", "tags", "inbound_rule", "outbound_rule"},
	"droplet":       {"name", "region", "size", "image", "backups", "monitoring", "ipv6", "public_networking", "tags", "ssh_keys", "user_data"},
	"monitor_alert": {"description", "type", "compare", "value", "window", "enabled", "tags", "alerts"},
}

var replacements = map[string]string{
	"inboundRules": "inbound_rule", "outboundRules": "outbound_rule", "emails": "email",
	"portRange": "port_range", "sourceAddresses": "source_addresses", "destinationAddresses": "destination_addresses",
	"publicKey": "public_key", "sshKeys": "ssh_keys", "userData": "user_data", "publicNetworking": "public_networking",
}

func terraformCommand(directory string, args ...string) *exec.Cmd {
	cmd := exec.Command("terraform", append([]string{"-chdir=" + directory}, args...)...)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "DIGITALOCEAN_") || strings.HasPrefix(key, "SPACES_") ||
			strings.HasPrefix(key, "TF_VAR_") || strings.HasPrefix(key, "TF_CLI_ARGS") ||
			strings.HasPrefix(key, "TF_LOG") || key == "TF_WORKSPACE" || key == "TF_CLI_CONFIG_FILE" || key == "TF_REATTACH_PROVIDERS" {
			continue
		}
		cmd.Env = append(cmd.Env, entry)
	}
	cmd.Env = append(cmd.Env, "TF_WORKSPACE=default", "TF_CLI_CONFIG_FILE="+os.DevNull)
	return cmd
}

func terraform(t *testing.T, args ...string) []byte {
	t.Helper()
	cmd := terraformCommand("terraform", args...)
	var diagnostics bytes.Buffer
	cmd.Stderr = &diagnostics
	result, err := cmd.Output()
	if err != nil {
		t.Fatalf("Terraform %v failed: %v\nstdout:\n%s\nstderr:\n%s", args, err, result, diagnostics.Bytes())
	}
	return result
}

func TestTerraformParity(t *testing.T) {
	if os.Getenv("LATCHLANE_TERRAFORM_PARITY") != "1" {
		t.Skip("set LATCHLANE_TERRAFORM_PARITY=1 to enable")
	}
	var version struct {
		Version string `json:"terraform_version"`
	}
	if err := json.Unmarshal(terraform(t, "version", "-json"), &version); err != nil || version.Version != "1.17.3" {
		t.Fatal("parity requires Terraform 1.17.3")
	}
	cases := fixtures(t)
	checkDeclarations(t, cases)
	checkTerraformDependencies(t)
	checkLookupBinding(t)
	logs := bufio.NewScanner(bytes.NewReader(terraform(t, "test", "-json", "-verbose")))
	logs.Buffer(make([]byte, 4096), 8<<20)
	seen := map[string]bool{}
	for logs.Scan() {
		var event planEvent
		if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		if event.State != nil && event.Run == "parity_existing" {
			if seen[event.Run] {
				t.Fatal("duplicate existing state")
			}
			seen[event.Run] = true
			i, err := hubinputs.Decode(bytes.NewReader(cases[event.Run]))
			if err != nil {
				t.Fatal(err)
			}
			resources, outputs, err := capture(t, i, "")
			if err != nil || len(resources) != 0 {
				t.Fatal("existing Pulumi registration")
			}
			actual := map[string]string{}
			for name, output := range event.State.Outputs {
				if output.Type != "string" {
					t.Fatal("non-string output")
				}
				actual[name] = output.Value
			}
			if !maps.Equal(actual, outputs) {
				t.Fatal("existing outputs differ")
			}
			data := event.State.Root.Resources
			if len(data) != 1 || data[0].Mode != "data" || data[0].Address != "data.digitalocean_droplet.existing[0]" || data[0].Type != "digitalocean_droplet" {
				t.Fatal("expected exactly one resolved ID lookup, zero managed resources and no sizes read")
			}
			expected := dropletResponse(t, "")
			expected["ipv4_address"] = expected["ipv4Address"]
			delete(expected, "ipv4Address")
			for field, value := range expected {
				if !reflect.DeepEqual(data[0].Values[field], value) {
					t.Errorf("lookup result differs for %s", field)
				}
			}
			continue
		}
		if event.Plan == nil || !strings.HasPrefix(event.Run, "parity_") {
			continue
		}
		if seen[event.Run] {
			t.Fatalf("duplicate plan for %s", event.Run)
		}
		seen[event.Run] = true
		t.Run(event.Run, func(t *testing.T) {
			comparePlan(t, event, cases[event.Run])
		})
	}
	if err := logs.Err(); err != nil {
		t.Fatal(err)
	}
	for name := range cases {
		if strings.HasPrefix(name, "parity_") && !seen[name] {
			t.Fatalf("missing evaluated plan for %s", name)
		}
	}
}

func canonical(t *testing.T, kind string, props map[string]any) string {
	t.Helper()
	if alert, ok := props["alerts"].(map[string]any); ok {
		props["alerts"] = []any{alert}
	}
	raw, err := json.Marshal(normalize(props))
	if err != nil {
		t.Fatal(err)
	}
	return kind + ":" + string(raw)
}

func normalize(v any) any {
	switch value := v.(type) {
	case map[string]any:
		result := make(map[string]any)
		for key, child := range value {
			child = normalize(child)
			if child == nil {
				continue
			}
			if replacement := replacements[key]; replacement != "" {
				key = replacement
			}
			result[key] = child
		}
		return result
	case []any:
		if len(value) == 0 {
			return nil
		}
		result := make([]any, 0, len(value))
		for _, child := range value {
			result = append(result, normalize(child))
		}
		slices.SortFunc(result, func(a, b any) int {
			x, _ := json.Marshal(a)
			y, _ := json.Marshal(b)
			return bytes.Compare(x, y)
		})
		return result
	default:
		return v
	}
}

func parseHCL(t *testing.T, path string) *hclsyntax.Body {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f, diags := hclsyntax.ParseConfig(raw, path, hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	return f.Body.(*hclsyntax.Body)
}

func checkDeclarations(t *testing.T, cases map[string]json.RawMessage) {
	t.Helper()
	var complete map[string]json.RawMessage
	if err := json.Unmarshal(cases["parity_no_alerts"], &complete); err != nil {
		t.Fatal(err)
	}
	defaults := map[string]json.RawMessage{}
	fixture := maps.Clone(complete)
	for _, block := range parseHCL(t, "terraform/variables.tf").Blocks {
		if block.Type != "variable" {
			continue
		}
		name := block.Labels[0]
		if _, ok := complete[name]; !ok {
			t.Fatalf("unexpected Terraform variable %s", name)
		}
		delete(complete, name)
		if attr := block.Body.Attributes["default"]; attr != nil {
			v, d := attr.Expr.Value(nil)
			if d.HasErrors() {
				t.Fatal(d)
			}
			raw, err := ctyjson.Marshal(v, v.Type())
			if err != nil {
				t.Fatal(err)
			}
			defaults[name] = raw
			if name != "owner_ssh_public_key" {
				delete(fixture, name)
			}
		}
	}
	if len(complete) != 0 {
		t.Fatalf("missing Terraform variable declarations: %v", slices.Collect(maps.Keys(complete)))
	}
	raw, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := hubinputs.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	_ = decoded
	all, err := json.Marshal(hubinputs.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	var actual map[string]json.RawMessage
	if err := json.Unmarshal(all, &actual); err != nil {
		t.Fatal(err)
	}
	for key, value := range defaults {
		if !reflect.DeepEqual(actual[key], value) {
			t.Errorf("different default for %s", key)
		}
	}
	declared := map[string]bool{}
	const testFile = "terraform/tests/hub.tftest.hcl"
	rawTest, err := os.ReadFile(testFile)
	if err != nil {
		t.Fatal(err)
	}
	var baseline, required map[string]json.RawMessage
	if json.Unmarshal(cases["parity_no_alerts"], &baseline) != nil || json.Unmarshal(cases["parity_defaults"], &required) != nil {
		t.Fatal("invalid parity baseline or defaults fixture")
	}
	for field, value := range defaults {
		if field != "owner_ssh_public_key" && !bytes.Equal(value, baseline[field]) {
			t.Errorf("baseline fixture value for %s must match its shared default", field)
		}
	}
	for _, block := range parseHCL(t, testFile).Blocks {
		if block.Type == "variables" {
			checkFixtureBindings(t, rawTest, block.Body.Attributes, "parity_defaults", required)
		}
		if block.Type == "run" {
			name := block.Labels[0]
			declared[name] = true
			var overrides map[string]json.RawMessage
			if err := json.Unmarshal(cases[name], &overrides); err != nil {
				t.Fatalf("invalid fixture for %s", name)
			}
			for field, value := range overrides {
				if bytes.Equal(value, baseline[field]) {
					delete(overrides, field)
				}
			}
			var bindings hclsyntax.Attributes
			for _, child := range block.Body.Blocks {
				if child.Type == "variables" {
					bindings = child.Body.Attributes
				}
			}
			checkFixtureBindings(t, rawTest, bindings, name, overrides)
		}
	}
	if len(declared) != len(cases) {
		t.Fatal("Terraform runs and fixture case counts differ")
	}
	for name := range cases {
		if !declared[name] {
			t.Errorf("missing Terraform run for %s", name)
		}
	}
}

func checkFixtureBindings(t *testing.T, raw []byte, bindings hclsyntax.Attributes, fixture string, fields map[string]json.RawMessage) {
	t.Helper()
	if len(bindings) != len(fields) {
		t.Errorf("%s has %d variable bindings, want %d", fixture, len(bindings), len(fields))
	}
	for field := range fields {
		attr := bindings[field]
		want := fmt.Sprintf(`jsondecode(file("../testdata/input-cases.json")).%s.%s`, fixture, field)
		if attr == nil || string(attr.Expr.Range().SliceBytes(raw)) != want {
			t.Errorf("%s variable %s must read its matching fixture field", fixture, field)
		}
	}
}

func checkTerraformDependencies(t *testing.T) {
	t.Helper()
	dependencies := map[string][]string{}
	for _, block := range parseHCL(t, "terraform/main.tf").Blocks {
		if block.Type != "resource" {
			continue
		}
		name := strings.Join(block.Labels, ".")
		kind := strings.TrimPrefix(block.Labels[0], "digitalocean_")
		for field, attr := range block.Body.Attributes {
			if field != "count" && field != "for_each" && field != "depends_on" && !slices.Contains(parityFields[kind], field) {
				t.Errorf("%s attribute %s is missing from the parity comparison", name, field)
			}
			for _, ref := range attr.Expr.Variables() {
				if len(ref) < 2 {
					continue
				}
				if member, ok := ref[1].(hcl.TraverseAttr); ok {
					dependencies[name] = append(dependencies[name], ref.RootName()+"."+member.Name)
				}
			}
		}
		for _, nested := range block.Body.Blocks {
			field := nested.Type
			if field == "lifecycle" {
				if attr := nested.Body.Attributes["prevent_destroy"]; attr != nil {
					value, diags := attr.Expr.Value(nil)
					if diags.HasErrors() || !value.RawEquals(cty.False) {
						t.Errorf("%s must remain unprotected; destruction requires owner approval", name)
					}
				}
			}
			if field == "dynamic" {
				field = nested.Labels[0]
			}
			if field != "lifecycle" && !slices.Contains(parityFields[kind], field) {
				t.Errorf("%s block %s is missing from the parity comparison", name, field)
			}
		}
	}
	for resource, expected := range map[string][]string{
		"digitalocean_droplet.hub":   {"digitalocean_firewall.hub", "digitalocean_ssh_key.admin", "digitalocean_tag.hub"},
		"digitalocean_firewall.hub":  {"digitalocean_tag.hub"},
		"digitalocean_ssh_key.admin": {"digitalocean_tag.hub"},
	} {
		for _, dep := range expected {
			if !slices.Contains(dependencies[resource], dep) {
				t.Errorf("Terraform resource %s missing dependency on %s", resource, dep)
			}
		}
	}
}

func TestTerraformInvalidKeyExpressionDiagnostics(t *testing.T) {
	if os.Getenv("LATCHLANE_TERRAFORM_PARITY") != "1" {
		t.Skip("set LATCHLANE_TERRAFORM_PARITY=1 to enable")
	}
	raw, err := os.ReadFile("terraform/tests/hub.tftest.hcl")
	if err != nil {
		t.Fatal(err)
	}
	prelude, _, found := strings.Cut(string(raw), `run "parity_defaults"`)
	if !found {
		t.Fatal("missing mock test prelude")
	}
	const sentinel = "SYNTHETIC_INVALID_VALUE"
	// Remove the binding by its HCL range: terraform fmt aligns it differently
	// as the shared prelude gains variables. The CLI value must reach validation.
	file, diags := hclsyntax.ParseConfig([]byte(prelude), "diagnostic.tftest.hcl", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	removed := false
	for _, block := range file.Body.(*hclsyntax.Body).Blocks {
		if block.Type == "variables" {
			if attr := block.Body.Attributes["ssh_public_key"]; attr != nil {
				r := attr.Range()
				prelude = prelude[:r.Start.Byte] + prelude[r.End.Byte:]
				removed = true
				break
			}
		}
	}
	if !removed {
		t.Fatal("missing mock SSH key binding")
	}
	module := copyTerraformModule(t)
	if err := os.WriteFile(filepath.Join(module, "tests", "diagnostic.tftest.hcl"), []byte(prelude+`run "invalid_key_diagnostic" {
 command = plan
}
`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"-no-color", "-json"} {
		t.Run(format, func(t *testing.T) {
			cmd := terraformCommand(module, "test", "-filter=tests/diagnostic.tftest.hcl", "-var=ssh_public_key="+sentinel, format)
			var diagnostics bytes.Buffer
			cmd.Stderr = &diagnostics
			out, err := cmd.Output()
			out = append(out, diagnostics.Bytes()...)
			if err == nil || !bytes.Contains(out, []byte("SSH key must be canonical")) || bytes.Contains(out, []byte(sentinel)) {
				t.Fatal("invalid key expression diagnostic must fail validation and redact input")
			}
		})
	}
}

func comparePlan(t *testing.T, event planEvent, rawInputs []byte) {
	t.Helper()
	inputs, err := hubinputs.Decode(bytes.NewReader(rawInputs))
	if err != nil {
		t.Fatal(err)
	}
	resources, outputs, err := capture(t, inputs, "")
	if err != nil {
		t.Fatal(err)
	}
	actual := make(map[string]string)
	for key, value := range event.Plan.Outputs {
		actual[key] = value.After
	}
	if !maps.Equal(outputs, actual) {
		t.Errorf("outputs differ: Terraform %v Pulumi %v", actual, outputs)
	}
	var tfResources, goResources []string
	for _, r := range event.Plan.Resources {
		if r.Mode != "managed" {
			continue
		}
		kind := strings.TrimPrefix(r.Type, "digitalocean_")
		fields, ok := parityFields[kind]
		if !ok {
			t.Fatalf("unexpected Terraform resource %s", r.Type)
		}
		props := make(map[string]any)
		for _, field := range fields {
			props[field] = r.Change.After[field]
		}
		if kind == "ssh_key" || kind == "droplet" {
			field, want := "public_key", inputs.OwnerSSHPublicKey
			if kind == "droplet" {
				field = "user_data"
				want, _, err = Bootstrap(inputs)
				if err != nil {
					t.Fatal(err)
				}
			}
			var sensitive map[string]any
			if err := json.Unmarshal(r.Change.AfterSensitive, &sensitive); err != nil {
				t.Fatal(err)
			}
			if r.Change.After[field] != want || (sensitive[field] != nil && sensitive[field] != false) {
				t.Errorf("%s.%s must expose the complete validated public value for plan review", r.Type, field)
			}
		}
		tfResources = append(tfResources, canonical(t, kind, props))
	}
	for _, r := range resources {
		if r.RegisterRPC == nil || r.RegisterRPC.GetProtect() {
			t.Errorf("%s must register without protection; destruction requires owner approval", r.TypeToken)
		}
		kind := map[string]string{
			"digitalocean:index/tag:Tag": "tag", "digitalocean:index/sshKey:SshKey": "ssh_key",
			"digitalocean:index/firewall:Firewall": "firewall", "digitalocean:index/droplet:Droplet": "droplet",
			"digitalocean:index/monitorAlert:MonitorAlert": "monitor_alert",
		}[r.TypeToken]
		if kind == "" {
			t.Fatalf("unexpected Pulumi resource %s", r.TypeToken)
		}
		goResources = append(goResources, canonical(t, kind, r.Inputs.Mappable()))
	}
	slices.Sort(tfResources)
	slices.Sort(goResources)
	if !slices.Equal(tfResources, goResources) {
		t.Errorf("resources differ:\nTerraform %v\nPulumi %v", tfResources, goResources)
	}
}

// Both evaluated probes need the production module, shared templates and the
// fixture-relative validation inputs in an external temporary checkout.
func copyTerraformModule(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	module := filepath.Join(dir, "infra", "digitalocean", "terraform")
	for _, name := range []string{"terraform", "testdata", "host"} {
		if err := os.CopyFS(filepath.Join(dir, "infra", "digitalocean", name), os.DirFS(name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.CopyFS(filepath.Join(dir, "internal", "netpolicy"), os.DirFS("../../internal/netpolicy")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cloud-init.yaml.tmpl", "nftables.conf.tmpl"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "infra", "digitalocean", name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return module
}

func TestTerraformCustomPrefixParity(t *testing.T) {
	if os.Getenv("LATCHLANE_TERRAFORM_PARITY") != "1" {
		t.Skip("set LATCHLANE_TERRAFORM_PARITY=1 to enable")
	}
	inputs, err := hubinputs.Decode(bytes.NewReader(fixtures(t)["parity_no_alerts"]))
	if err != nil {
		t.Fatal(err)
	}
	// Derive a nondefault network, including a different hub address, from the
	// existing safe default. The upper half remains a canonical private prefix.
	base := netip.MustParsePrefix(inputs.OverlayCIDR)
	address := base.Addr()
	for range 1 << (32 - base.Bits() - 1) {
		address = address.Next()
	}
	inputs.OverlayCIDR = netip.PrefixFrom(address, base.Bits()+1).String()
	if _, err := inputs.Validate(); err != nil {
		t.Fatal(err)
	}
	rawInputs, err := json.Marshal(inputs)
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the same strict JSON decoder used by deployment.
	if _, err := hubinputs.Decode(bytes.NewReader(rawInputs)); err != nil {
		t.Fatal(err)
	}
	module := copyTerraformModule(t)
	if err := os.WriteFile(filepath.Join(module, "custom.tfvars.json"), rawInputs, 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("terraform/tests/hub.tftest.hcl")
	if err != nil {
		t.Fatal(err)
	}
	prelude, _, found := strings.Cut(string(raw), `run "parity_defaults"`)
	if !found {
		t.Fatal("missing production mock prelude")
	}
	testFile := filepath.Join(module, "tests", "custom.tftest.hcl")
	if err := os.WriteFile(testFile, []byte(prelude+`run "parity_custom" {
 command = plan
}
`), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := terraformCommand(module, "test", "-json", "-verbose", "-filter=tests/custom.tftest.hcl", "-var-file=custom.tfvars.json")
	// Bound this external mock evaluation; no providers perform real operations.
	bounded := exec.CommandContext(ctx, cmd.Path, cmd.Args[1:]...)
	bounded.Env = cmd.Env
	cmd = bounded
	var diagnostics bytes.Buffer
	cmd.Stderr = &diagnostics
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("custom-prefix mock evaluation failed: %v\nstdout:\n%s\nstderr:\n%s", err, output, diagnostics.Bytes())
	}
	logs := bufio.NewScanner(bytes.NewReader(output))
	logs.Buffer(make([]byte, 4096), 8<<20)
	count := 0
	for logs.Scan() {
		var event planEvent
		if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		if event.Plan != nil && event.Run == "parity_custom" {
			count++
			comparePlan(t, event, rawInputs)
		}
	}
	if err := logs.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("custom-prefix plan was not evaluated exactly once")
	}
}

func checkLookupBinding(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile("terraform/main.tf")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, block := range parseHCL(t, "terraform/main.tf").Blocks {
		if block.Type != "data" || block.Labels[0] != "digitalocean_droplet" {
			continue
		}
		found = true
		if len(block.Body.Attributes) != 2 || string(block.Body.Attributes["id"].Expr.Range().SliceBytes(raw)) != "tonumber(var.existing_droplet_id)" || string(block.Body.Attributes["count"].Expr.Range().SliceBytes(raw)) != `var.target == "existing" ? 1 : 0` {
			t.Fatal("lookup must be ID-only and existing-only")
		}
	}
	if !found {
		t.Fatal("missing lookup declaration")
	}
	var inspectBlocks func([]*hclsyntax.Block)
	mockFound, overrides := false, 0
	inspectBlocks = func(blocks []*hclsyntax.Block) {
		for _, block := range blocks {
			if block.Type == "mock_data" && len(block.Labels) == 1 && block.Labels[0] == "digitalocean_droplet" {
				mockFound = true
				if !responseFixtureDependency(block.Body.Attributes["defaults"]) {
					t.Error("droplet mock must depend on shared response fixture")
				}
			}
			if block.Type == "override_data" {
				target := block.Body.Attributes["target"]
				if target != nil {
					for _, ref := range target.Expr.Variables() {
						if len(ref) >= 2 && ref.RootName() == "data" && ref[1].(hcl.TraverseAttr).Name == "digitalocean_droplet" {
							overrides++
							if !responseFixtureDependency(block.Body.Attributes["values"]) {
								t.Error("droplet override must depend on shared response fixture")
							}
						}
					}
				}
			}
			inspectBlocks(block.Body.Blocks)
		}
	}
	inspectBlocks(parseHCL(t, "terraform/tests/hub.tftest.hcl").Blocks)
	if !mockFound || overrides == 0 {
		t.Fatal("missing shared droplet fixture bindings")
	}
}

func TestIndexedDependencyTraversal(t *testing.T) {
	expr, d := hclsyntax.ParseExpression([]byte("digitalocean_tag.hub[0].name"), "fixture", hcl.InitialPos)
	if d.HasErrors() {
		t.Fatal(d)
	}
	refs := expr.Variables()
	if len(refs) != 1 || refs[0].RootName() != "digitalocean_tag" || refs[0][1].(hcl.TraverseAttr).Name != "hub" {
		t.Fatal("indexed traversal lost resource root/member")
	}
}

func responseFixtureDependency(attr *hclsyntax.Attribute) bool {
	if attr == nil {
		return false
	}
	found := false
	valid := true
	_ = hclsyntax.VisitAll(attr.Expr, func(node hclsyntax.Node) hcl.Diagnostics {
		if literal, ok := node.(*hclsyntax.LiteralValueExpr); ok {
			if literal.Val.Type() != cty.String || literal.Val.IsNull() || !slices.Contains([]string{"../testdata/droplet-responses.json", "."}, literal.Val.AsString()) {
				valid = false
			}
		}
		call, ok := node.(*hclsyntax.FunctionCallExpr)
		if ok && !slices.Contains([]string{"file", "jsondecode", "merge", "join"}, call.Name) {
			valid = false
		}
		if !ok || call.Name != "file" || len(call.Args) != 1 {
			return nil
		}
		value, diagnostics := call.Args[0].Value(nil)
		if !diagnostics.HasErrors() && value.IsKnown() && !value.IsNull() && value.Type() == cty.String && value.AsString() == "../testdata/droplet-responses.json" {
			found = true
		}
		return nil
	})
	return found && valid
}

func TestResponseFixtureDependency(t *testing.T) {
	for _, test := range []struct {
		expression string
		want       bool
	}{
		{`jsondecode( file( "../testdata/droplet-responses.json" ) ).default`, true},
		{"{ ipv4_address = \"192.0.2.10\" } # jsondecode(file(\"../testdata/droplet-responses.json\")).default", false},
		{`merge(jsondecode(file("../testdata/droplet-responses.json")).default, { id = 12345 })`, false},
	} {
		expr, diagnostics := hclsyntax.ParseExpression([]byte(test.expression), "fixture", hcl.InitialPos)
		if diagnostics.HasErrors() {
			t.Fatal(diagnostics)
		}
		if responseFixtureDependency(&hclsyntax.Attribute{Expr: expr}) != test.want {
			t.Fatal("incorrect shared response binding decision")
		}
	}
}
