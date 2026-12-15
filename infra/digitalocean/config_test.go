package digitalocean

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestOfflineTerraformCLIConfiguration(t *testing.T) {
	terraform, err := exec.LookPath("terraform")
	if err != nil {
		t.Skip("Terraform unavailable")
	}
	terraform, err = filepath.Abs(terraform)
	if err != nil {
		t.Fatal("resolve Terraform")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal("protect fixture")
	}
	bad := filepath.Join(dir, "explicit.tfrc")
	for _, name := range []string{bad, filepath.Join(dir, ".terraformrc"), filepath.Join(dir, "terraform.rc")} {
		if err := os.WriteFile(name, []byte("provider_installation { INVALID NONSECRET FIXTURE\n"), 0600); err != nil {
			t.Fatal("write fixture")
		}
	}
	t.Setenv("HOME", dir)
	t.Setenv("REAL_TERRAFORM", terraform)
	for _, explicit := range []string{"", bad} {
		t.Setenv("TF_CLI_CONFIG_FILE", explicit)
		if explicit == "" {
			if err := os.Unsetenv("TF_CLI_CONFIG_FILE"); err != nil {
				t.Fatal(err)
			}
		}
		control := exec.Command(terraform, "version", "-json")
		var diagnostics bytes.Buffer
		control.Stderr = &diagnostics
		_ = control.Run()
		if diagnostics.Len() == 0 {
			t.Fatal("hostile CLI config control was not observed")
		}
		cmd := terraformCommand(dir, "version", "-json")
		diagnostics.Reset()
		cmd.Stderr = &diagnostics
		if err := cmd.Run(); err != nil || diagnostics.Len() != 0 {
			t.Fatal("parity command loaded hostile CLI configuration")
		}
	}
	// Exercise the actual gate script. Only its tool dispatch is replaced:
	// each Terraform call loads real CLI configuration via a read-only version query.
	for name, script := range map[string]string{
		"go":        "#!/bin/sh\nexit 0\n",
		"terraform": "#!/bin/sh\n[ \"${TF_REATTACH_PROVIDERS+x}\" != x ] || exit 97\nexec \"$REAL_TERRAFORM\" version -json\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0700); err != nil {
			t.Fatal("write dispatch fixture")
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	// A benign dispatch fixture rejects inherited provider reattachment before
	// invoking the real CLI. No external provider process is started.
	t.Setenv("TF_REATTACH_PROVIDERS", `{"NONSECRET-provider":{"Pid":0}}`)
	control := exec.Command("terraform", "version", "-json")
	if err := control.Run(); err == nil || control.ProcessState.ExitCode() != 97 {
		t.Fatal("reattachment dispatch control was not observed")
	}
	if err := terraformCommand(dir, "version", "-json").Run(); err != nil {
		t.Fatal("parity command retained provider reattachment override")
	}
	for _, explicit := range []string{"", bad} {
		t.Setenv("TF_CLI_CONFIG_FILE", explicit)
		if explicit == "" {
			if err := os.Unsetenv("TF_CLI_CONFIG_FILE"); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("bash", "verify-offline.sh")
		var diagnostics bytes.Buffer
		cmd.Stderr = &diagnostics
		if err := cmd.Run(); err != nil || diagnostics.Len() != 0 {
			t.Fatal("offline gate loaded hostile CLI configuration")
		}
	}
}

// Stop at the script's first Go dispatch, after inspecting the real module graph.
// This is an isolation regression, not a substitute for the full offline gate.
func TestOfflineGoWorkspaceIsolation(t *testing.T) {
	realGo, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	realGo, err = filepath.Abs(realGo)
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, value string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	replacement := filepath.Join(dir, "replacement with spaces")
	if err := os.Mkdir(replacement, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(replacement, "go.mod"), []byte("module golang.org/x/crypto\ngo 1.27.3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	workspace := write("go.work", "go 1.27.3\nuse "+strconv.Quote(root)+"\nreplace golang.org/x/crypto => "+strconv.Quote(replacement)+"\n", 0600)
	persisted := write("goenv", "GOWORK="+workspace+"\nGOFLAGS=-run=NoTestsSelected\n", 0600)
	result := filepath.Join(dir, "module.json")
	write("go", `#!/bin/sh
[ "$1 $2 $3" = 'test ./internal/cli ./infra/digitalocean/...' ] || exit 90
[ "$GOFLAGS" = -mod=readonly ] && [ "$GO111MODULE" = on ] || exit 91
[ "$GOPROXY" = "$EXPECTED_PROXY" ] && [ "$GOTOOLCHAIN" = "$EXPECTED_TOOLCHAIN" ] && [ "$GOCACHE" = "$EXPECTED_CACHE" ] && [ "$GOMODCACHE" = "$EXPECTED_MODCACHE" ] || exit 92
"$REAL_GO" list -m -json golang.org/x/crypto > "$MODULE_RESULT" || exit 93
exit 42
`, 0700)
	// Re-export reviewed values explicitly; GOENV=off must not discard them.
	normal, err := exec.Command(realGo, "env", "-json", "GOCACHE", "GOMODCACHE", "GOTOOLCHAIN").Output()
	if err != nil {
		t.Fatal("read Go environment controls")
	}
	var exports map[string]string
	if err := json.Unmarshal(normal, &exports); err != nil {
		t.Fatal("decode Go environment controls")
	}
	for name, value := range exports {
		t.Setenv(name, value)
	}
	t.Setenv("GO111MODULE", "on")
	// Populate the module cache while the network is still allowed. Dependencies that
	// only build on other platforms (for example Darwin-only purego) are absent from a
	// fresh Linux cache, and the GOPROXY=off control below would fail to load the graph.
	if out, err := exec.Command(realGo, "mod", "download").CombinedOutput(); err != nil {
		t.Fatalf("populate module cache: %v: %s", err, out)
	}
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOFLAGS", "")
	for _, source := range []string{"ambient", "persisted"} {
		t.Run(source, func(t *testing.T) {
			t.Setenv("GOWORK", workspace)
			t.Setenv("GOENV", "off")
			if source == "persisted" {
				if err := os.Unsetenv("GOWORK"); err != nil {
					t.Fatal(err)
				}
				t.Setenv("GOENV", persisted)
			}
			inspect := func(data []byte) bool {
				var module struct{ Replace *struct{ Dir string } }
				if err := json.Unmarshal(data, &module); err != nil {
					t.Fatal("invalid module graph result")
				}
				return module.Replace != nil && module.Replace.Dir == replacement
			}
			control := exec.Command(realGo, "list", "-m", "-json", "golang.org/x/crypto")
			data, err := control.Output()
			if err != nil || !inspect(data) {
				t.Fatal("workspace replacement control not observed")
			}
			beforeWork, beforeEnv := os.Getenv("GOWORK"), os.Getenv("GOENV")
			cmd := exec.Command("bash", "verify-offline.sh")
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "REAL_GO="+realGo, "MODULE_RESULT="+result,
				"GOFLAGS=-run=NoTestsSelected", "EXPECTED_PROXY="+os.Getenv("GOPROXY"), "EXPECTED_TOOLCHAIN="+os.Getenv("GOTOOLCHAIN"), "EXPECTED_CACHE="+os.Getenv("GOCACHE"), "EXPECTED_MODCACHE="+os.Getenv("GOMODCACHE"))
			if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 42 {
				t.Fatal("first Go dispatch failed isolation or selection controls")
			}
			data, err = os.ReadFile(result)
			if err != nil || inspect(data) || strings.Contains(string(data), `"Replace"`) {
				t.Fatal("offline gate accepted external workspace module")
			}
			if os.Getenv("GOWORK") != beforeWork || os.Getenv("GOENV") != beforeEnv {
				t.Fatal("parent Go environment changed")
			}
		})
	}
}
