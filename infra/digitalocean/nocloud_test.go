package digitalocean

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/operatorworks/latchlane/internal/hubinputs"
	"gopkg.in/yaml.v3"
)

// This prepares public NoCloud seed files only. The owner boots the guest.
func TestPrepareNoCloudFixture(t *testing.T) {
	if os.Getenv("LATCHLANE_NOCLOUD_PREPARE") != "1" {
		t.Skip("explicit external NoCloud preparation only")
	}
	dir := os.Getenv("LATCHLANE_NOCLOUD_DIR")
	if !filepath.IsAbs(dir) {
		t.Fatal("external absolute seed directory required")
	}
	repo, err := filepath.Abs("../..")
	if err != nil || !externalSeed(repo, dir) {
		t.Fatal("seed directory must be a real external path")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("owner-created 0700 seed directory required")
	}
	inputs, err := hubinputs.LoadFile(os.Getenv("LATCHLANE_NOCLOUD_INPUTS"))
	if err != nil || inputs.Target != "new" {
		t.Fatal("valid public new-host inputs required")
	}
	data, _, err := Bootstrap(inputs)
	if err != nil {
		t.Fatal("bootstrap render failed")
	}
	// A fixture-only receipt records service state before any test SSH login.
	data, err = injectBootReceipt(data)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"user-data": data, "meta-data": noCloudMetadata(inputs)} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal("seed output must not exist")
		}
		_, err = f.WriteString(content)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			t.Fatal("seed publication failed")
		}
	}
}

// injectBootReceipt validates the rendered fixture before any seed publication.
func injectBootReceipt(data string) (string, error) {
	const anchor = "      case \"$ssh_state\" in"
	if strings.Count(data, anchor) != 1 {
		return "", errors.New("boot receipt anchor must occur once")
	}
	return strings.Replace(data, "      case \"$ssh_state\" in", "      printf '%s\\n' \"$ssh_state\" > /var/lib/latchlane-boot-ssh-state\n      case \"$ssh_state\" in", 1), nil
}

func TestBootReceiptInjection(t *testing.T) {
	inputs, err := hubinputs.Decode(bytes.NewReader(fixtures(t)["parity_no_alerts"]))
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := Bootstrap(inputs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := injectBootReceipt(data); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"", data + data} {
		if _, err := injectBootReceipt(invalid); err == nil {
			t.Fatal("ambiguous receipt anchor accepted")
		}
	}
}

// externalSeed canonicalizes both sides before containment; it never writes seeds.
func externalSeed(checkout, seed string) bool {
	repo, err := filepath.EvalSymlinks(checkout)
	if err != nil {
		return false
	}
	resolved, err := filepath.EvalSymlinks(seed)
	if err != nil || resolved != filepath.Clean(seed) {
		return false
	}
	rel, err := filepath.Rel(repo, resolved)
	return err == nil && rel != "." && (rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

func TestExternalSeedCanonicalContainment(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "worktree")
	seed := filepath.Join(repo, "seed")
	external := filepath.Join(root, "seed")
	for _, path := range []string{seed, external} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if externalSeed(repo, root+"/./worktree/seed") || externalSeed(root+"/./worktree", seed) || externalSeed(repo, repo) {
		t.Fatal("internal seed accepted")
	}
	if !externalSeed(repo, external) {
		t.Fatal("external seed rejected")
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(external, alias); err != nil {
		t.Fatal(err)
	}
	if externalSeed(repo, alias) {
		t.Fatal("linked seed accepted")
	}
}

// Inputs have already passed the canonical public-key validator.
func noCloudMetadata(inputs hubinputs.Inputs) string {
	return "instance-id: latchlane-nocloud-fixture\nlocal-hostname: latchlane-fixture\npublic-keys:\n  - " + inputs.OwnerSSHPublicKey + "\n"
}

func TestNoCloudMetadataOwnerKey(t *testing.T) {
	inputs, err := hubinputs.Decode(bytes.NewReader(fixtures(t)["parity_no_alerts"]))
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		Instance string   `yaml:"instance-id"`
		Host     string   `yaml:"local-hostname"`
		Keys     []string `yaml:"public-keys"`
	}
	rendered := noCloudMetadata(inputs)
	if err := yaml.Unmarshal([]byte(rendered), &metadata); err != nil {
		t.Fatal("invalid metadata YAML")
	}
	if metadata.Instance != "latchlane-nocloud-fixture" || metadata.Host != "latchlane-fixture" || len(metadata.Keys) != 1 || metadata.Keys[0] != inputs.OwnerSSHPublicKey || strings.Contains(rendered, inputs.SSHPublicKey) {
		t.Fatal("NoCloud provisioning key boundary failed")
	}
}
