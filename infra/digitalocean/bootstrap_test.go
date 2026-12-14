package digitalocean

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func bootstrapFiles(t *testing.T) map[string]string {
	t.Helper()
	var cloud struct {
		Files []struct {
			Path    string `yaml:"path"`
			Content string `yaml:"content"`
		} `yaml:"write_files"`
	}
	if err := yaml.Unmarshal([]byte(template), &cloud); err != nil {
		t.Fatal(err)
	}
	files := make(map[string]string)
	for _, file := range cloud.Files {
		files[file.Path] = file.Content
	}
	return files
}

func TestFirewallLifecycle(t *testing.T) {
	files := bootstrapFiles(t)
	firewall := files["/usr/local/sbin/latchlane-firewall"]
	for _, scenario := range []string{"success", "check", "load", "list", "policy", "enable"} {
		t.Run(scenario, func(t *testing.T) {
			base := t.TempDir()
			write := func(name, body string, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(base, name), []byte(body), mode); err != nil {
					t.Fatal(err)
				}
			}
			write("firewall", firewall, 0700)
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
  '-c -f /etc/nftables.conf') test "$PROBE_SCENARIO" != check ;;
  '-f /etc/nftables.conf')
    test "$PROBE_SCENARIO" != load
    printf 'managed policy\n' > "$PROBE_RULES" ;;
  'list chain inet latchlane forward')
    test "$PROBE_SCENARIO" != list
    if test "$PROBE_SCENARIO" = policy; then printf 'unexpected policy\n'; else printf 'policy drop;\n'; fi ;;
  *) exit 1 ;;
esac
`, 0700)
			cmd := exec.Command("/bin/sh", filepath.Join(base, "firewall"))
			cmd.Env = append(os.Environ(), "PATH="+base+":"+os.Getenv("PATH"),
				"PROBE_SCENARIO="+scenario, "PROBE_LOG="+filepath.Join(base, "log"),
				"PROBE_FORWARDING="+filepath.Join(base, "forwarding"), "PROBE_RULES="+filepath.Join(base, "rules"))
			output, err := cmd.CombinedOutput()
			if (err == nil) != (scenario == "success") || len(output) != 0 {
				t.Fatal("unexpected firewall load result")
			}
			forwarding, err := os.ReadFile(filepath.Join(base, "forwarding"))
			wantForwarding := "0\n"
			if scenario == "success" {
				wantForwarding = "1\n"
			}
			if err != nil || string(forwarding) != wantForwarding {
				t.Fatal("failed firewall load enabled forwarding")
			}
			rules, err := os.ReadFile(filepath.Join(base, "rules"))
			if err != nil || ((scenario == "check" || scenario == "load") && string(rules) != "old policy\n") {
				t.Fatal("failed load removed active policy")
			}
			log, err := os.ReadFile(filepath.Join(base, "log"))
			if err != nil || !strings.HasPrefix(string(log), "sysctl -w net.ipv4.ip_forward=0\n") {
				t.Fatal("load did not disable forwarding first")
			}
			if scenario == "success" && !strings.HasSuffix(string(log), "nft list chain inet latchlane forward\nsysctl -w net.ipv4.ip_forward=1\n") {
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
