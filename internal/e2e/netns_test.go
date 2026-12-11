//go:build linux

package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/operatorworks/latchlane/infra/digitalocean"
	"github.com/operatorworks/latchlane/internal/hubinputs"
	"github.com/operatorworks/latchlane/internal/state"
	"github.com/operatorworks/latchlane/internal/wgconfig"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

func invoke(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
}

func TestNamespaceHandshake(t *testing.T) {
	if os.Getenv("LATCHLANE_WG_INTEGRATION") != "1" {
		t.Skip("set LATCHLANE_WG_INTEGRATION=1 to enable")
	}
	var missing []string
	for _, tool := range []string{"ip", "wg", "wg-quick", "nft", "ping"} {
		if _, err := exec.LookPath(tool); err != nil {
			missing = append(missing, tool)
		}
	}
	if len(missing) > 0 {
		t.Skipf("missing tools: %s", strings.Join(missing, ", "))
	}
	suffix := hex.EncodeToString(randBytes())
	hub, first, second := "llh"+suffix, "lla"+suffix, "llb"+suffix
	cleanup := func(ns string) {
		t.Cleanup(func() {
			if _, err := invoke("ip", "netns", "del", ns); err != nil {
				t.Errorf("namespace cleanup failed: %s", ns)
			}
		})
	}
	if _, err := invoke("ip", "netns", "add", hub); err != nil {
		t.Skip("network namespace capability unavailable")
	}
	cleanup(hub)
	if _, err := invoke("ip", "-n", hub, "link", "add", "wgprobe", "type", "wireguard"); err != nil {
		t.Skip("kernel WireGuard capability unavailable")
	}
	if _, err := invoke("ip", "netns", "exec", hub, "nft", "list", "tables"); err != nil {
		t.Skip("network namespace nftables capability unavailable")
	}
	run := func(args ...string) []byte {
		t.Helper()
		out, err := invoke(args...)
		if err != nil {
			t.Fatalf("%s failed (%v)", strings.Join(args, " "), err)
		}
		return out
	}
	in := func(ns string, args ...string) []byte {
		t.Helper()
		return run(append([]string{"ip", "netns", "exec", ns}, args...)...)
	}
	for _, ns := range []string{first, second} {
		run("ip", "netns", "add", ns)
		cleanup(ns)
	}
	for _, ns := range []string{hub, first, second} {
		run("ip", "-n", ns, "link", "set", "lo", "up")
	}
	for index, ns := range []string{first, second} {
		hDev, sDev := fmt.Sprintf("hub%d", index), fmt.Sprintf("spoke%d", index)
		run("ip", "-n", hub, "link", "add", hDev, "type", "veth", "peer", "name", sDev, "netns", ns)
		run("ip", "-n", hub, "addr", "add", fmt.Sprintf("192.0.2.%d/30", 1+index*4), "dev", hDev)
		run("ip", "-n", ns, "addr", "add", fmt.Sprintf("192.0.2.%d/30", 2+index*4), "dev", sDev)
		run("ip", "-n", hub, "link", "set", hDev, "up")
		run("ip", "-n", ns, "link", "set", sDev, "up")
	}
	key, err := state.Generate()
	if err != nil {
		t.Fatal("hub key generation failed")
	}
	n := state.Network{CIDR: netip.MustParsePrefix("10.231.77.0/24"), Hub: key, Revision: 1}
	a, err := n.Add("first")
	if err != nil {
		t.Fatal("peer generation failed")
	}
	b, err := n.Add("second")
	if err != nil {
		t.Fatal("peer generation failed")
	}
	sshPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("fixture SSH key generation failed")
	}
	pub, err := ssh.NewPublicKey(sshPublic)
	if err != nil {
		t.Fatal("fixture SSH key encoding failed")
	}
	inputs := hubinputs.Defaults()
	inputs.Name = "namespace-test"
	inputs.AdminCIDRs = []string{"8.8.8.8/32"}
	inputs.SSHPublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	cloud, _, err := digitalocean.Bootstrap(inputs)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		WriteFiles []struct {
			Path    string
			Content string
		} `yaml:"write_files"`
	}
	if err := yaml.Unmarshal([]byte(cloud), &document); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	rules := ""
	for _, file := range document.WriteFiles {
		if file.Path == "/etc/nftables.conf" {
			rules = file.Content
		}
	}
	if rules == "" {
		t.Fatal("bootstrap nftables policy is missing")
	}
	in(hub, "nft", "-f", write("nftables.conf", []byte(rules)))
	in(hub, "sysctl", "-w", "net.ipv4.ip_forward=1")
	const outside = "198.18.0.1"
	hubConfig := strings.ReplaceAll(string(wgconfig.Hub(&n)), b.Address.String()+"/32", b.Address.String()+"/32, "+outside+"/32")
	aConfig := strings.ReplaceAll(string(wgconfig.Peer(&n, a, netip.MustParseAddrPort("192.0.2.1:51820"))), n.CIDR.String(), n.CIDR.String()+", "+outside+"/32")
	in(hub, "wg-quick", "up", write("hub/wg0.conf", []byte(hubConfig)))
	in(first, "wg-quick", "up", write("first/wg0.conf", []byte(aConfig)))
	in(second, "wg-quick", "up", write("second/wg0.conf", wgconfig.Peer(&n, b, netip.MustParseAddrPort("192.0.2.5:51820"))))
	run("ip", "-n", second, "addr", "add", outside+"/32", "dev", "lo")
	in(second, "ping", "-c", "1", "-W", "2", "10.231.77.1")
	in(first, "ping", "-c", "2", "-W", "2", b.Address.String())
	handshakes := strings.Fields(string(in(hub, "wg", "show", "wg0", "latest-handshakes")))
	if len(handshakes) != 4 || handshakes[1] == "0" || handshakes[3] == "0" {
		t.Fatal("expected two WireGuard handshakes")
	}
	in(second, "nft", "add", "table", "inet", "latchlane_probe")
	in(second, "nft", "add", "chain", "inet", "latchlane_probe", "input", "{ type filter hook input priority filter; }")
	in(second, "nft", "add", "counter", "inet", "latchlane_probe", "outside_echo")
	in(second, "nft", "add", "rule", "inet", "latchlane_probe", "input", "ip", "daddr", outside,
		"icmp", "type", "echo-request", "counter", "name", "outside_echo")
	in(hub, "ping", "-c", "1", "-W", "2", outside)
	count := func() string {
		return string(in(second, "nft", "list", "counter", "inet", "latchlane_probe", "outside_echo"))
	}
	if !strings.Contains(count(), "packets 1 ") {
		t.Fatal("destination probe did not observe the control request")
	}
	denyPing := func(destination string) {
		t.Helper()
		_, err := invoke("ip", "netns", "exec", first, "ping", "-c", "1", "-W", "2", destination)
		status, ok := err.(*exec.ExitError)
		if !ok || status.ExitCode() != 1 {
			t.Fatal("expected ping to be denied")
		}
	}
	denyPing(outside)
	if !strings.Contains(count(), "packets 1 ") {
		t.Fatal("out-of-overlay request reached the destination")
	}
	in(hub, "wg", "set", "wg0", "peer", string(a.Key.Public), "remove")
	denyPing(b.Address.String())
}

func randBytes() []byte {
	random := make([]byte, 4)
	_, _ = rand.Read(random)
	return random
}
