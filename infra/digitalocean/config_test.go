package digitalocean

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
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
