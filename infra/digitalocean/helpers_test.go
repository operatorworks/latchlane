package digitalocean

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDocumentedLifecycleIsolation(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, helpers, found := strings.Cut(string(raw), "latchlane_tf() {")
	if !found {
		t.Fatal("missing lifecycle helpers")
	}
	helpers, _, _ = strings.Cut("latchlane_tf() {"+helpers, "\n```")
	_, planning, found := strings.Cut(string(raw), "latchlane_tf latchlane infra validate")
	if !found {
		t.Fatal("missing validation and planning block")
	}
	planning, _, _ = strings.Cut("latchlane_tf latchlane infra validate"+planning, "\n```")
	for _, shell := range []string{"bash", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			path, err := exec.LookPath(shell)
			if err != nil {
				t.Skip("shell unavailable")
			}
			dir := t.TempDir()
			startup := filepath.Join(dir, "startup")
			marker := filepath.Join(dir, "startup-ran")
			if err := os.WriteFile(startup, []byte(`export TF_WORKSPACE=other TF_VAR_max_monthly_usd=100
export TF_CLI_ARGS=-auto-approve TF_LOG=TRACE
export PULUMI_SKIP_CONFIRMATIONS=1 PULUMI_OPTION_YES=1
touch "$STARTUP_MARKER"
`), 0600); err != nil {
				t.Fatal(err)
			}
			const stub = `#!/bin/sh
printf '%s\n' "command=${0##*/}" "workspace=${TF_WORKSPACE-unset}" "variable=${TF_VAR_max_monthly_usd-unset}" "cli=${TF_CLI_ARGS-unset}" "log=${TF_LOG-unset}" "skip=${PULUMI_SKIP_CONFIRMATIONS-unset}" "option=${PULUMI_OPTION_YES-unset}"
printf '%s\n' "$DIGITALOCEAN_TOKEN" "$TF_PLUGIN_CACHE_DIR" "$TF_DATA_DIR" "$STATE" "$PULUMI_BACKEND_URL" "$PULUMI_CONFIG_PASSPHRASE_FILE" "$LATCHLANE_IAC_INPUTS"
printf 'arg=<%s>\n' "$@"
`
			for _, name := range []string{"latchlane", "terraform", "pulumi", "probe"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(stub), 0700); err != nil {
					t.Fatal(err)
				}
			}
			// Set BASH_ENV only after the parent starts, as an existing shell's
			// startup may do. Exercise the exact documented helpers and plan block.
			cmd := exec.Command(path, "-c", `export BASH_ENV="$STARTUP_FILE"
`+helpers+`
latchlane_tf terraform 'literal argument with spaces'
latchlane_pulumi pulumi 'literal argument with spaces'
`+planning+`
probe parent
`)
			cmd.Env = append(os.Environ(),
				"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "BASH_ENV=", "STARTUP_FILE="+startup, "STARTUP_MARKER="+marker,
				"TF_WORKSPACE=inherited", "TF_VAR_max_monthly_usd=77", "TF_CLI_ARGS=inherited-cli", "TF_LOG=inherited-log",
				"PULUMI_SKIP_CONFIRMATIONS=inherited-skip", "PULUMI_OPTION_YES=inherited-option",
				"DIGITALOCEAN_TOKEN=synthetic-credential", "TF_PLUGIN_CACHE_DIR=synthetic-cache", "TF_DATA_DIR=synthetic-data", "STATE=synthetic-state",
				"PULUMI_BACKEND_URL=synthetic-backend", "PULUMI_CONFIG_PASSPHRASE_FILE=synthetic-passphrase", "LATCHLANE_IAC_INPUTS=reviewed-inputs",
				"INPUTS=reviewed snapshot.tfvars.json", "TF_DIR=reviewed module", "PLAN=reviewed plan")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("documented commands failed: %v", err)
			}
			const retained = "synthetic-credential\nsynthetic-cache\nsynthetic-data\nsynthetic-state\nsynthetic-backend\nsynthetic-passphrase\nreviewed-inputs\n"
			const tf = "workspace=default\nvariable=unset\ncli=unset\nlog=unset\nskip=inherited-skip\noption=inherited-option\n"
			const pu = "workspace=inherited\nvariable=77\ncli=inherited-cli\nlog=inherited-log\nskip=unset\noption=unset\n"
			const parent = "workspace=inherited\nvariable=77\ncli=inherited-cli\nlog=inherited-log\nskip=inherited-skip\noption=inherited-option\n"
			want := fmt.Sprintf("command=terraform\n%s%sarg=<literal argument with spaces>\ncommand=pulumi\n%s%sarg=<literal argument with spaces>\ncommand=latchlane\n%s%sarg=<infra>\narg=<validate>\narg=<--inputs-file>\narg=<reviewed snapshot.tfvars.json>\narg=<--json>\ncommand=terraform\n%s%sarg=<-chdir=reviewed module>\narg=<plan>\narg=<-input=false>\narg=<-var-file=reviewed snapshot.tfvars.json>\narg=<-out=reviewed plan>\ncommand=probe\n%s%sarg=<parent>\n", tf, retained, pu, retained, tf, retained, tf, retained, parent, retained)
			if string(out) != want {
				t.Fatal("helpers changed environment preservation, isolation, parent environment or command arguments")
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("inherited Bash startup code ran")
			}
		})
	}
}

func TestDocumentedTerraformInvalidFilePreflight(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, helpers, found := strings.Cut(string(raw), "latchlane_tf() {")
	if !found {
		t.Fatal("missing lifecycle helpers")
	}
	helpers, _, _ = strings.Cut("latchlane_tf() {"+helpers, "\n```")
	var blocks []string
	for _, block := range strings.Split(string(raw), "```sh\n")[1:] {
		block, _, _ = strings.Cut(block, "\n```")
		if strings.HasPrefix(block, "latchlane_tf latchlane infra validate") {
			blocks = append(blocks, block)
		}
	}
	if len(blocks) != 2 {
		t.Fatal("expected preflight blocks for planning and console review")
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "latchlane")
	if err := exec.Command("go", "build", "-o", binary, "../../cmd/latchlane").Run(); err != nil {
		t.Fatal("build actual preflight CLI")
	}
	const sentinel = "SYNTHETIC_INVALID_SSH_FILE_VALUE"
	var inputs map[string]any
	if json.Unmarshal(fixtures(t)["parity_no_alerts"], &inputs) != nil {
		t.Fatal("decode fixture")
	}
	inputs["ssh_public_key"] = sentinel
	invalid, err := json.Marshal(inputs)
	if err != nil {
		t.Fatal(err)
	}
	inputFile := filepath.Join(dir, "inputs.tfvars.json")
	if err := os.WriteFile(inputFile, invalid, 0600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "terraform-called")
	if err := os.WriteFile(filepath.Join(dir, "terraform"), []byte("#!/bin/sh\ntouch \"$TF_CALLED\"\nexit 99\n"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, shell := range []string{"bash", "zsh"} {
		if _, err := exec.LookPath(shell); err != nil {
			t.Skip("shell unavailable")
		}
		for i, block := range blocks {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			cmd := exec.CommandContext(ctx, shell, "-c", helpers+"\n"+block)
			cmd.Env = append(os.Environ(), "BASH_ENV=", "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"INPUTS="+inputFile, "WORKDIR="+dir, "TF_DIR="+dir, "PLAN="+filepath.Join(dir, "plan"), "TF_CALLED="+marker)
			var out, diagnostics bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &diagnostics
			err := cmd.Run()
			cancel()
			var failure struct{ Error string }
			if err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 2 || out.Len() != 0 ||
				json.Unmarshal(diagnostics.Bytes(), &failure) != nil || failure.Error == "" || bytes.Contains(diagnostics.Bytes(), []byte(sentinel)) {
				t.Fatalf("%s preflight block %d failed to reject and redact invalid SSH file input", shell, i)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("Terraform invoked after rejected strict preflight")
			}
		}
	}
}
