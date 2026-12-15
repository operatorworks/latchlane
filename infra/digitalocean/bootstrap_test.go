package digitalocean

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/operatorworks/latchlane/internal/hubinputs"
	"github.com/operatorworks/latchlane/internal/state"
	"github.com/operatorworks/latchlane/internal/wgconfig"
	"gopkg.in/yaml.v3"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func bootstrapFiles(t *testing.T) map[string]string {
	t.Helper()
	var cloud struct {
		Files []struct {
			Path    string `yaml:"path"`
			Content string `yaml:"content"`
		} `yaml:"write_files"`
	}
	inputs, err := hubinputs.Decode(bytes.NewReader(fixtures(t)["parity_no_alerts"]))
	if err != nil {
		t.Fatal(err)
	}
	rendered, _, err := Bootstrap(inputs)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte(rendered), &cloud); err != nil {
		t.Fatal(err)
	}
	files := make(map[string]string)
	for _, file := range cloud.Files {
		files[file.Path] = file.Content
	}
	return files
}

func TestFirewallLifecycle(t *testing.T) {
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Fatal("TestFirewallLifecycle requires GNU sha256sum on PATH with -c --status support")
	}
	files := bootstrapFiles(t)
	firewall := files["/usr/local/sbin/latchlane-firewall"]
	for _, scenario := range []string{"success", "check", "load", "list", "policy", "enable", "flush", "missing-input", "missing-forward", "missing-input-rule", "source-race"} {
		t.Run(scenario, func(t *testing.T) {
			base := t.TempDir()
			write := func(name, body string, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(base, name), []byte(body), mode); err != nil {
					t.Fatal(err)
				}
			}
			candidate := files["/etc/nftables.conf"]
			switch scenario {
			case "flush":
				candidate = "flush ruleset\n"
			case "missing-input":
				start, end := strings.Index(candidate, "  chain input {"), strings.Index(candidate, "  chain forward {")
				candidate = candidate[:start] + candidate[end:]
			case "missing-input-rule":
				for _, line := range strings.Split(candidate, "\n") {
					if strings.Contains(line, "tcp dport 22") {
						candidate = strings.Replace(candidate, line+"\n", "", 1)
						break
					}
				}
			case "missing-forward":
				start := strings.Index(candidate, "  chain forward {")
				candidate = candidate[:start] + "}\n"
			}
			write("candidate", candidate, 0600)
			write("expected", files["/etc/nftables.conf"], 0600)
			// Substitute filesystem locations only; execute the rendered production helper.
			script := strings.ReplaceAll(firewall, "/etc/nftables.conf", filepath.Join(base, "candidate"))
			script = strings.ReplaceAll(script, "/run/latchlane-firewall.XXXXXX", filepath.Join(base, "stage.XXXXXX"))
			write("firewall", script, 0700)
			write("forwarding", "1\n", 0600)
			write("rules", "old policy\n", 0600)
			write("sysctl", `#!/bin/sh
set -eu
printf '%s\n' "sysctl $*" >> "$PROBE_LOG"
case "$*" in
  '-w net.ipv4.ip_forward=0') printf '0\n' > "$PROBE_FORWARDING" ;;
  '-w net.ipv4.ip_forward=1')
    printf '1\n' > "$PROBE_FORWARDING"
    test "$PROBE_SCENARIO" != enable ;;
  *) exit 1 ;;
esac
`, 0700)
			write("nft", `#!/bin/sh
set -eu
printf '%s\n' "nft $*" >> "$PROBE_LOG"
case "$*" in
  '-c -f '*)
    test -f "$3"
    printf '%s\n' "$3" > "$PROBE_CHECKED"
    test "$PROBE_SCENARIO" != check
    if test "$PROBE_SCENARIO" = source-race; then printf 'flush ruleset\n' > "$PROBE_CANDIDATE"; fi ;;
  '-f '*)
    test "$2" = "$(cat "$PROBE_CHECKED")"
    cmp "$2" "$PROBE_EXPECTED"
    test "$PROBE_SCENARIO" != load
    printf 'managed policy\n' > "$PROBE_RULES" ;;
  'list chain inet latchlane_foundation forward')
    test "$PROBE_SCENARIO" != list
    if test "$PROBE_SCENARIO" = policy; then printf 'unexpected policy\n'; else printf 'policy drop;\n'; fi ;;
  *) exit 1 ;;
esac
`, 0700)
			cmd := exec.Command("/bin/sh", filepath.Join(base, "firewall"))
			cmd.Env = append(os.Environ(), "PATH="+base+":"+os.Getenv("PATH"),
				"PROBE_EXPECTED="+filepath.Join(base, "expected"), "PROBE_CHECKED="+filepath.Join(base, "checked"), "PROBE_CANDIDATE="+filepath.Join(base, "candidate"),
				"PROBE_SCENARIO="+scenario, "PROBE_LOG="+filepath.Join(base, "log"),
				"PROBE_FORWARDING="+filepath.Join(base, "forwarding"), "PROBE_RULES="+filepath.Join(base, "rules"))
			output, err := cmd.CombinedOutput()
			if (err == nil) != (scenario == "success" || scenario == "source-race") || len(output) != 0 {
				t.Fatal("unexpected firewall load result")
			}
			forwarding, err := os.ReadFile(filepath.Join(base, "forwarding"))
			wantForwarding := "0\n"
			if scenario == "success" || scenario == "source-race" {
				wantForwarding = "1\n"
			}
			if err != nil || string(forwarding) != wantForwarding {
				t.Fatal("failed firewall load enabled forwarding")
			}
			rules, err := os.ReadFile(filepath.Join(base, "rules"))
			if err != nil || ((scenario == "check" || scenario == "load" || scenario == "flush" || strings.HasPrefix(scenario, "missing-")) && string(rules) != "old policy\n") {
				t.Fatal("failed load removed active policy")
			}
			log, err := os.ReadFile(filepath.Join(base, "log"))
			if err != nil || !strings.HasPrefix(string(log), "sysctl -w net.ipv4.ip_forward=0\n") {
				t.Fatal("load did not disable forwarding first")
			}
			stages, globErr := filepath.Glob(filepath.Join(base, "stage.*"))
			if globErr != nil || len(stages) != 0 {
				t.Fatal("staged policy was retained")
			}
			if scenario == "flush" || strings.HasPrefix(scenario, "missing-") {
				if strings.Contains(string(log), "nft ") {
					t.Fatal("incomplete policy reached nft before completeness validation")
				}
			}
			if (scenario == "success" || scenario == "source-race") && !strings.HasSuffix(string(log), "nft list chain inet latchlane_foundation forward\nsysctl -w net.ipv4.ip_forward=1\n") {
				t.Fatal("forwarding enabled before policy verification")
			}
		})
	}
}

func TestFirewallUnitOrdering(t *testing.T) {
	files := bootstrapFiles(t)
	nft := files["/etc/systemd/system/nftables.service.d/latchlane.conf"]
	for _, required := range []string{
		"After=systemd-sysctl.service\n", "Requires=systemd-sysctl.service\n",
		"ExecStart=\nExecStart=/usr/local/sbin/latchlane-firewall\n",
		"ExecReload=\nExecReload=/usr/local/sbin/latchlane-firewall\n",
		"ExecStop=\nExecStop=/usr/sbin/sysctl -w net.ipv4.ip_forward=0\n",
		"ExecStopPost=/usr/sbin/sysctl -w net.ipv4.ip_forward=0\n",
	} {
		if !strings.Contains(nft, required) {
			t.Fatal("firewall unit omitted lifecycle protection")
		}
	}
	wg := files["/etc/systemd/system/wg-quick@wg0.service.d/latchlane.conf"]
	if !strings.Contains(wg, "Requires=nftables.service\nAfter=nftables.service\n") {
		t.Fatal("tunnel startup does not require policy")
	}
	if files["/etc/sysctl.d/90-latchlane.conf"] != "net.ipv4.ip_forward = 0\n" {
		t.Fatal("forwarding is not disabled on boot")
	}
	bootstrap := files["/usr/local/sbin/latchlane-bootstrap"]
	reload, apply, restart := strings.Index(bootstrap, "systemctl daemon-reload\n"), strings.Index(bootstrap, "sysctl -p /etc/sysctl.d/90-latchlane.conf\n"), strings.Index(bootstrap, "systemctl restart nftables\n")
	if reload < 0 || apply < reload || restart < apply {
		t.Fatal("bootstrap did not reload deferred units and disable forwarding before firewall restart")
	}
}

func TestNewHostGuardPreservesSharedPolicy(t *testing.T) {
	files := bootstrapFiles(t)
	policy := files["/etc/nftables.conf"]
	if strings.Contains(policy, "flush ruleset") || !strings.HasPrefix(policy, "add table inet latchlane_foundation\ndelete table inet latchlane_foundation\n") || strings.Contains(policy, "table inet latchlane {") {
		t.Fatal("new-host guard must atomically replace only its own table")
	}
	if !strings.Contains(policy, "policy drop;") || !strings.Contains(policy, "iifname \"wg0\" tcp dport 22 drop") {
		t.Fatal("new-host guard lost foundation forwarding or SSH isolation")
	}
}

func TestCanonicalPolicyDigest(t *testing.T) {
	files := bootstrapFiles(t)
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(files["/etc/nftables.conf"])))
	if !strings.Contains(files["/usr/local/sbin/latchlane-firewall"], "'"+digest+"'") {
		t.Fatal("loader digest does not bind exact policy bytes")
	}
}

func testPython(t *testing.T) string {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("offline bootstrap tests require python3 on PATH")
	}
	return python
}

func TestSharedBootstrapAssets(t *testing.T) {
	i, err := hubinputs.Decode(bytes.NewReader(fixtures(t)["parity_no_alerts"]))
	if err != nil {
		t.Fatal(err)
	}
	cloud, hub, err := Bootstrap(i)
	if err != nil {
		t.Fatal(err)
	}
	if len([]byte(cloud)) >= 60*1024 {
		t.Fatal("cloud-init too large")
	}
	var doc struct {
		AllowPublic *bool `yaml:"allow_public_ssh_keys"`
		Users       []struct {
			Name, Sudo string
			Keys       []string `yaml:"ssh_authorized_keys"`
		}
		Files []struct{ Path, Content, Encoding, Permissions string } `yaml:"write_files"`
	}
	if err := yaml.Unmarshal([]byte(cloud), &doc); err != nil {
		t.Fatal("invalid cloud-init YAML")
	}
	if doc.AllowPublic == nil || *doc.AllowPublic || len(doc.Users) != 2 || doc.Users[0].Name != "latchlane-owner" || doc.Users[0].Sudo != "ALL=(ALL) NOPASSWD:ALL" || doc.Users[1].Sudo != "" || len(doc.Users[0].Keys) != 1 || len(doc.Users[1].Keys) != 1 || doc.Users[0].Keys[0] != i.OwnerSSHPublicKey || doc.Users[1].Keys[0] != i.SSHPublicKey {
		t.Fatal("owner/admin key boundary")
	}
	raw, _ := hostAssets.ReadFile("host/assets.json")
	var manifest []hostAsset
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	for _, asset := range manifest {
		found := false
		for _, file := range doc.Files {
			if file.Path != asset.Path {
				continue
			}
			found = true
			actual, err := base64.StdEncoding.DecodeString(file.Content)
			original, readErr := hostAssets.ReadFile("host/" + asset.Source)
			if !strings.HasSuffix(asset.Source, ".tmpl") && !bytes.Equal(actual, original) {
				t.Fatal("rendered executable or unit differs from reviewed source bytes")
			}
			expected := strings.NewReplacer("@OVERLAY_CIDR@", i.OverlayCIDR, "@OVERLAY_HUB@", hub.String()).Replace(string(original))
			if err != nil || readErr != nil || string(actual) != expected || file.Encoding != "b64" || file.Permissions != asset.Mode {
				t.Fatal("shared asset mismatch")
			}
		}
		if !found {
			t.Fatal("missing host asset")
		}
	}
	resources, _, err := capture(t, i, "")
	if err != nil {
		t.Fatal(err)
	}
	key := resources["digitalocean:index/sshKey:SshKey/admin"].Inputs.Mappable()["publicKey"]
	if key != i.OwnerSSHPublicKey {
		t.Fatal("provisioning key must belong to owner")
	}
	existing, err := hubinputs.Decode(bytes.NewReader(fixtures(t)["parity_existing"]))
	if err != nil {
		t.Fatal(err)
	}
	cloud, _, err = Bootstrap(existing)
	if err != nil || cloud != "" {
		t.Fatal("existing mode must not render cloud-init")
	}
}

func TestBootstrapCloudInitSchema(t *testing.T) {
	i, err := hubinputs.Decode(bytes.NewReader(fixtures(t)["parity_no_alerts"]))
	if err != nil {
		t.Fatal(err)
	}
	cloud, _, err := Bootstrap(i)
	if err != nil {
		t.Fatal(err)
	}
	// Read only the installed schema library; never invoke cloud-init host setup.
	code := `import sys
try:
 import yaml,jsonschema
 from cloudinit.config.schema import get_schema
except ImportError:
 sys.exit(77)
jsonschema.Draft4Validator(get_schema()).validate(yaml.safe_load(sys.stdin.read()))
`
	cmd := exec.Command(testPython(t), "-IB", "-c", code)
	cmd.Stdin = strings.NewReader(cloud)
	if err := cmd.Run(); err != nil {
		if status, ok := err.(*exec.ExitError); ok && status.ExitCode() == 77 {
			t.Skip("installed cloud-init schema library unavailable")
		}
		t.Fatal("rendered cloud-init fails installed schema validation")
	}
}

func TestWrapperAcceptsRenderer(t *testing.T) {
	i, err := hubinputs.Decode(bytes.NewReader(fixtures(t)["parity_existing"]))
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := i.Validate()
	if err != nil {
		t.Fatal(err)
	}
	key, err := state.Generate()
	if err != nil {
		t.Fatal("key generation failed")
	}
	n := &state.Network{CIDR: prefix, Hub: key, Revision: 1}
	module, err := filepath.Abs("host/latchlane-admin.py")
	if err != nil {
		t.Fatal(err)
	}
	for count := range 3 {
		if count > 0 {
			if _, err := n.Add([]string{"first", "second"}[count-1]); err != nil {
				t.Fatal(err)
			}
		}
		code := `import importlib.util,json,sys
s=importlib.util.spec_from_file_location("admin",sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
p={"overlay_cidr":sys.argv[2],"interface":"wg0","port":51820}
b=sys.stdin.buffer.read();assert m.render(m.parse(b,p))==b
`
		cmd := exec.Command(testPython(t), "-I", "-B", "-c", code, module, i.OverlayCIDR)
		cmd.Stdin = bytes.NewReader(wgconfig.Hub(n))
		if err := cmd.Run(); err != nil {
			t.Fatal("wrapper rejected renderer grammar")
		}
	}
}

func TestDeploymentOverlayBootstrap(t *testing.T) {
	input, err := hubinputs.Decode(bytes.NewReader(fixtures(t)["parity_deployment_overlay"]))
	if err != nil {
		t.Fatal(err)
	}
	cloud, hub, err := Bootstrap(input)
	if err != nil || hub.String() != "10.77.0.1" {
		t.Fatal("explicit deployment hub address differs")
	}
	var doc struct {
		Files []struct{ Path, Content string } `yaml:"write_files"`
	}
	if err := yaml.Unmarshal([]byte(cloud), &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, file := range doc.Files {
		if file.Path != "/etc/latchlane/latchlane.nft" {
			continue
		}
		policy, err := base64.StdEncoding.DecodeString(file.Content)
		if err != nil || !strings.Contains(string(policy), "ip saddr 10.77.0.0/24 ip daddr 10.77.0.0/24") || strings.Contains(string(policy), "@OVERLAY_") {
			t.Fatal("explicit deployment source/destination policy differs")
		}
		found = true
	}
	if !found {
		t.Fatal("missing deployment policy")
	}
	_, outputs, err := capture(t, input, "")
	if err != nil || outputs["overlay_hub_address"] != "10.77.0.1" {
		t.Fatal("explicit deployment output differs")
	}
}
