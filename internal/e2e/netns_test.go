//go:build linux

package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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

func TestNamespaceHandshake(t *testing.T) { namespaceHandshake(t, false) }

func TestHostPolicyCoexistence(t *testing.T) { namespaceHandshake(t, true) }

func namespaceHandshake(t *testing.T, coexistence bool) {
	if os.Getenv("LATCHLANE_WG_INTEGRATION") != "1" {
		t.Skip("set LATCHLANE_WG_INTEGRATION=1 to enable")
	}
	var missing []string
	for _, tool := range []string{"ip", "wg", "wg-quick", "nft", "ping", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			missing = append(missing, tool)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("missing tools: %s", strings.Join(missing, ", "))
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
		t.Fatal("network namespace capability unavailable")
	}
	cleanup(hub)
	if _, err := invoke("ip", "-n", hub, "link", "add", "wgprobe", "type", "wireguard"); err != nil {
		t.Fatal("kernel WireGuard capability unavailable")
	}
	if _, err := invoke("ip", "netns", "exec", hub, "nft", "list", "tables"); err != nil {
		t.Fatal("network namespace nftables capability unavailable")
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
	n := state.Network{CIDR: netip.MustParsePrefix(hubinputs.Defaults().OverlayCIDR), Hub: key, Revision: 1}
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
	inputs.OwnerSSHPublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/"
	inputs.Name = "namespace-test"
	inputs.AdminCIDRs = []string{"8.8.8.8/32"}
	inputs.SSHPublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	inputs.OverlayCIDR = n.CIDR.String()
	cloud, overlayHub, err := digitalocean.Bootstrap(inputs)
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
		if file.Path == "/etc/latchlane/latchlane.nft" {
			decoded, err := base64.StdEncoding.DecodeString(file.Content)
			if err != nil {
				t.Fatal("policy decoding failed")
			}
			rules = string(decoded)
		}
	}
	if rules == "" {
		t.Fatal("bootstrap nftables policy is missing")
	}
	policyFile := write("nftables.conf", []byte(rules))
	var sentinel string
	if coexistence {
		in(hub, "nft", "add", "table", "inet", "foreign_sentinel")
		in(hub, "nft", "add", "chain", "inet", "foreign_sentinel", "input", "{ type filter hook input priority filter; policy accept; }")
		sentinel = string(in(hub, "nft", "-s", "list", "table", "inet", "foreign_sentinel"))
	}
	in(hub, "nft", "-c", "-f", policyFile)
	in(hub, "nft", "-f", policyFile)
	in(hub, "sysctl", "-w", "net.ipv4.ip_forward=1")
	if coexistence {
		in(hub, "nft", "-f", policyFile)
		if string(in(hub, "nft", "-s", "list", "table", "inet", "foreign_sentinel")) != sentinel {
			t.Fatal("foreign table changed")
		}
		run("ip", "-n", first, "route", "add", "192.0.2.4/30", "via", "192.0.2.1")
		run("ip", "-n", second, "route", "add", "192.0.2.0/30", "via", "192.0.2.5")
		in(first, "ping", "-c", "1", "-W", "2", "192.0.2.6")
	}
	const outside = "198.18.0.1"
	hubConfig := strings.ReplaceAll(string(wgconfig.Hub(&n)), b.Address.String()+"/32", b.Address.String()+"/32, "+outside+"/32")
	aConfig := strings.ReplaceAll(string(wgconfig.Peer(&n, a, netip.MustParseAddrPort("192.0.2.1:51820"))), n.CIDR.String(), n.CIDR.String()+", "+outside+"/32, 192.0.2.6/32")
	in(hub, "wg-quick", "up", write("hub/wg0.conf", []byte(hubConfig)))
	in(first, "wg-quick", "up", write("first/wg0.conf", []byte(aConfig)))
	in(second, "wg-quick", "up", write("second/wg0.conf", wgconfig.Peer(&n, b, netip.MustParseAddrPort("192.0.2.5:51820"))))
	run("ip", "-n", second, "addr", "add", outside+"/32", "dev", "lo")
	in(second, "ping", "-c", "1", "-W", "2", overlayHub.String())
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
	// The request must arrive; the scoped hub input policy denies its reply.
	_, controlErr := invoke("ip", "netns", "exec", hub, "ping", "-c", "1", "-W", "2", outside)
	controlStatus, ok := controlErr.(*exec.ExitError)
	if !ok || controlStatus.ExitCode() != 1 {
		t.Fatal("expected out-of-overlay reply denial")
	}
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
	// Both boundary directions have valid routes and receiving cryptokey filters.
	// Target counters distinguish a policy verdict from unrelated packet loss.
	if coexistence {
		run("ip", "-n", first, "route", "del", "192.0.2.6/32", "dev", "wg0")
		in(first, "ping", "-c", "1", "-W", "2", "192.0.2.6")
		run("ip", "-n", first, "route", "add", "192.0.2.6/32", "dev", "wg0")
	}
	// Test-only cryptokey authorization above admits outside; prove source filtering.
	in(first, "nft", "add", "table", "inet", "source_probe")
	in(first, "nft", "add", "chain", "inet", "source_probe", "input", "{ type filter hook input priority filter; }")
	in(first, "nft", "add", "counter", "inet", "source_probe", "arrival")
	in(first, "nft", "add", "rule", "inet", "source_probe", "input", "iifname", "wg0", "ip", "saddr", outside,
		"ip", "daddr", a.Address.String(), "icmp", "type", "echo-request", "counter", "name", "arrival")
	sourceCount := func() {
		t.Helper()
		if !strings.Contains(string(in(first, "nft", "list", "counter", "inet", "source_probe", "arrival")), "packets 1 ") {
			t.Fatal("source-prefix arrival count mismatch")
		}
	}
	in(hub, "nft", "delete", "table", "inet", "latchlane")
	in(second, "ping", "-I", outside, "-c", "1", "-W", "2", a.Address.String())
	sourceCount()
	in(hub, "nft", "-c", "-f", policyFile)
	in(hub, "nft", "-f", policyFile)
	sourceLoss, sourceErr := invoke("ip", "netns", "exec", second, "ping", "-I", outside, "-c", "1", "-W", "2", a.Address.String())
	sourceStatus, ok := sourceErr.(*exec.ExitError)
	if !ok || sourceStatus.ExitCode() != 1 || !strings.Contains(string(sourceLoss), "1 packets transmitted, 0 received, 100% packet loss") {
		t.Fatal("expected exact source-prefix ping loss")
	}
	sourceCount()
	run("ip", "-n", second, "route", "add", a.Address.String()+"/32", "via", "192.0.2.5")
	for _, ns := range []string{first, second} {
		in(ns, "nft", "add", "table", "inet", "boundary_probe")
		in(ns, "nft", "add", "chain", "inet", "boundary_probe", "input", "{ type filter hook input priority filter; }")
		in(ns, "nft", "add", "counter", "inet", "boundary_probe", "arrival")
		iface, destination := "wg0", a.Address.String()
		if ns == second {
			iface, destination = "spoke1", "192.0.2.6"
		}
		in(ns, "nft", "add", "rule", "inet", "boundary_probe", "input", "iifname", iface, "ip", "daddr", destination, "icmp", "type", "echo-request", "counter", "name", "arrival")
	}
	boundaryCount := func(ns string, packets string) {
		t.Helper()
		if !strings.Contains(string(in(ns, "nft", "list", "counter", "inet", "boundary_probe", "arrival")), "packets "+packets+" ") {
			t.Fatal("boundary arrival count mismatch")
		}
	}
	// Positive controls remove only the test-owned table, then restore it immediately.
	in(hub, "nft", "delete", "table", "inet", "latchlane")
	in(first, "ping", "-I", a.Address.String(), "-c", "1", "-W", "2", "192.0.2.6")
	in(second, "ping", "-I", "192.0.2.6", "-c", "1", "-W", "2", a.Address.String())
	boundaryCount(first, "1")
	boundaryCount(second, "1")
	in(hub, "nft", "-c", "-f", policyFile)
	in(hub, "nft", "-f", policyFile)
	denyPing("192.0.2.6")
	_, reverseErr := invoke("ip", "netns", "exec", second, "ping", "-I", "192.0.2.6", "-c", "1", "-W", "2", a.Address.String())
	reverseStatus, ok := reverseErr.(*exec.ExitError)
	if !ok || reverseStatus.ExitCode() != 1 {
		t.Fatal("expected reverse boundary denial")
	}
	boundaryCount(first, "1")
	boundaryCount(second, "1")
	run("ip", "-n", second, "route", "del", a.Address.String()+"/32")
	if coexistence {
		// Underlay SSH works while the same wildcard listener is denied through wg0.
		server := exec.Command("ip", "netns", "exec", hub, "python3", "-I", "-c", `import socket
s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",22));s.listen()
while True:
 c,_=s.accept();c.close()
`)
		if err := server.Start(); err != nil {
			t.Fatal("test listener failed")
		}
		t.Cleanup(func() { _ = server.Process.Kill(); _ = server.Wait() })
		connect := `import socket,sys
try: socket.create_connection((sys.argv[1],22),1).close()
except TimeoutError: sys.exit(42)
except OSError: sys.exit(2)
`
		ready := false
		for range 20 {
			if _, err := invoke("ip", "netns", "exec", first, "python3", "-I", "-c", connect, "192.0.2.1"); err == nil {
				ready = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !ready {
			t.Fatal("control SSH listener unreachable")
		}
		in(hub, "nft", "delete", "table", "inet", "latchlane")
		in(first, "python3", "-I", "-c", connect, overlayHub.String())
		in(hub, "nft", "-f", policyFile)
		if _, err := invoke("ip", "netns", "exec", first, "python3", "-I", "-c", connect, overlayHub.String()); err == nil {
			t.Fatal("wg0 SSH admitted")
		} else if status, ok := err.(*exec.ExitError); !ok || status.ExitCode() != 42 {
			t.Fatal("SSH probe failed without an expected socket denial")
		}
		// Defensive IPv6 input/forward isolation, even if an owner manually adds v6 addresses.
		in(hub, "sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
		for index, ns := range []string{hub, first, second} {
			run("ip", "-n", ns, "-6", "addr", "add", fmt.Sprintf("2001:db8::%d/64", index+1), "dev", "wg0", "nodad")
		}
		in(hub, "wg", "set", "wg0", "peer", string(a.Key.Public), "allowed-ips", a.Address.String()+"/32,2001:db8::2/128")
		in(hub, "wg", "set", "wg0", "peer", string(b.Key.Public), "allowed-ips", b.Address.String()+"/32,2001:db8::3/128")
		in(first, "wg", "set", "wg0", "peer", string(n.Hub.Public), "allowed-ips", n.CIDR.String()+",2001:db8::/64")
		in(second, "wg", "set", "wg0", "peer", string(n.Hub.Public), "allowed-ips", n.CIDR.String()+",2001:db8::/64")
		in(second, "nft", "add", "table", "inet", "v6_probe")
		in(second, "nft", "add", "counter", "inet", "v6_probe", "arrival")
		in(second, "nft", "add", "chain", "inet", "v6_probe", "input", "{ type filter hook input priority -100; policy accept; }")
		in(second, "nft", "add", "rule", "inet", "v6_probe", "input", "ip6", "saddr", "2001:db8::2", "icmpv6", "type", "echo-request", "counter", "name", "arrival")
		v6Count := func() {
			t.Helper()
			if !strings.Contains(string(in(second, "nft", "list", "counter", "inet", "v6_probe", "arrival")), "packets 1 ") {
				t.Fatal("IPv6 echo-request arrival count mismatch")
			}
		}
		in(hub, "nft", "delete", "table", "inet", "latchlane")
		for _, dest := range []string{"2001:db8::1", "2001:db8::3"} {
			in(first, "ping", "-6", "-c", "1", "-W", "2", dest)
		}
		v6Count()
		in(hub, "nft", "-f", policyFile)
		for _, dest := range []string{"2001:db8::1", "2001:db8::3"} {
			if _, err := invoke("ip", "netns", "exec", first, "ping", "-6", "-c", "1", "-W", "2", dest); err == nil {
				t.Fatal("IPv6 escaped scoped policy")
			} else if status, ok := err.(*exec.ExitError); !ok || status.ExitCode() != 1 {
				t.Fatal("IPv6 probe failed without expected packet loss")
			}
		}
		v6Count()
		// An independent drop cannot be bypassed by this table's accept verdict.
		in(hub, "nft", "add", "chain", "inet", "foreign_sentinel", "forward", "{ type filter hook forward priority filter; policy drop; }")
		denyPing(b.Address.String())
		in(hub, "nft", "delete", "chain", "inet", "foreign_sentinel", "forward")
		in(first, "ping", "-c", "1", "-W", "2", b.Address.String())
	}
	in(hub, "wg", "set", "wg0", "peer", string(a.Key.Public), "remove")
	denyPing(b.Address.String())
}

func randBytes() []byte {
	random := make([]byte, 4)
	_, _ = rand.Read(random)
	return random
}
