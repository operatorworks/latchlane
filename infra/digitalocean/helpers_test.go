package digitalocean

import (
	"bytes"
	"context"
	"crypto/sha1" // Match the provider representation in synthetic review fixtures.
	"crypto/sha256"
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
			want := fmt.Sprintf("command=terraform\n%s%sarg=<literal argument with spaces>\ncommand=pulumi\n%s%sarg=<literal argument with spaces>\ncommand=probe\n%s%sarg=<parent>\n", tf, retained, pu, retained, parent, retained)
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

// Execute the documented review/retry and approved-plan dispatch boundary. The
// only apply executable here is a harmless stub, never the Terraform binary.
func TestDocumentedSavedPlanApprovalAndReviewRetry(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	var helpers, review, guard string
	for _, block := range strings.Split(string(raw), "```sh\n")[1:] {
		block, _, _ = strings.Cut(block, "\n```")
		switch {
		case strings.HasPrefix(block, "latchlane_tf() {"):
			helpers = block
		case strings.Contains(block, "bootstrap-review.XXXXXXXX"):
			review = block
		case strings.HasPrefix(block, ": \"${APPROVED_PLAN_SHA256:"):
			guard = block
		}
	}
	if helpers == "" || review == "" || guard == "" {
		t.Fatal("missing executable procedure")
	}
	for _, shell := range []string{"bash", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			if _, err := exec.LookPath(shell); err != nil {
				t.Skip("shell unavailable")
			}
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			plan := filepath.Join(dir, "saved.tfplan")
			marker := filepath.Join(dir, "stub-dispatched")
			write := func(name string, raw []byte, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), raw, mode); err != nil {
					t.Fatal(err)
				}
			}
			const bootstrap = "# synthetic public bootstrap\n\n"
			encoded, err := json.Marshal(bootstrap)
			if err != nil {
				t.Fatal(err)
			}
			console, err := json.Marshal(string(encoded))
			if err != nil {
				t.Fatal(err)
			}
			write("console-fixture", console, 0600)
			planJSON, err := json.Marshal(map[string]any{"resource_changes": []any{map[string]any{
				"address": "digitalocean_droplet.hub", "type": "digitalocean_droplet", "mode": "managed", "change": map[string]any{"actions": []string{"create"}, "after": map[string]any{"user_data": fmt.Sprintf("%x", sha1.Sum([]byte(bootstrap)))}}}}})
			if err != nil {
				t.Fatal(err)
			}
			write("plan-fixture", planJSON, 0600)
			write("saved.tfplan", []byte("original approved saved plan bytes"), 0600)
			write("plan.success.sha256", []byte(fmt.Sprintf("%x\n", sha256.Sum256([]byte("original approved saved plan bytes")))), 0600)
			write("latchlane", []byte("#!/bin/sh\nexit 0\n"), 0700)
			write("terraform", []byte(`#!/bin/sh
case "$2" in
console) cat "$WORKDIR/console-fixture" ;;
show) cat "$WORKDIR/plan-fixture" ;;
apply) test "$3" = "$PLAN" && touch "$STUB_MARKER" ;;
*) exit 99 ;;
esac
`), 0700)
			run := func(block, approved string) error {
				t.Helper()
				cmd := exec.Command(shell, "-c", helpers+"\n"+block)
				cmd.Env = append(os.Environ(), "BASH_ENV=", "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
					"WORKDIR="+dir, "INPUTS="+filepath.Join(dir, "inputs.tfvars.json"), "TF_DIR="+dir, "PLAN="+plan,
					"APPROVED_PLAN_SHA256="+approved, "STUB_MARKER="+marker)
				// Raw procedure output remains private, including deliberate failures.
				return cmd.Run()
			}
			for range 2 {
				if err := run(review, ""); err != nil {
					t.Fatalf("review retry failed: %v", err)
				}
			}
			reviews, err := filepath.Glob(filepath.Join(dir, "bootstrap-review.*"))
			if err != nil || len(reviews) != 2 {
				t.Fatal("review attempts did not retain unique receipts")
			}
			var approved string
			for _, path := range reviews {
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != 0700 {
					t.Fatal("review directory is not owner-only")
				}
				content, err := os.ReadFile(filepath.Join(path, "cloud-init.yaml"))
				if err != nil || string(content) != bootstrap {
					t.Fatal("bootstrap bytes/newlines changed")
				}
				receipt, err := os.ReadFile(filepath.Join(path, "plan.sha256"))
				if err != nil {
					t.Fatal(err)
				}
				approved = strings.TrimSpace(string(receipt))
				for _, name := range []string{"plan.sha256", "console.json", "console.stderr", "plan.json", "plan.stderr", "cloud-init.yaml"} {
					info, err := os.Stat(filepath.Join(path, name))
					if err != nil || info.Mode().Perm() != 0600 {
						t.Fatal("review capture is not owner-only")
					}
				}
			}
			write("saved.tfplan", []byte("changed allowlist, same bootstrap"), 0600)
			if run(guard, approved) == nil {
				t.Fatal("changed plan passed approval guard")
			}
			if err := os.Remove(plan); err != nil {
				t.Fatal(err)
			}
			if run(guard, approved) == nil {
				t.Fatal("missing plan passed approval guard")
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("stub dispatched without approved bytes")
			}
			write("saved.tfplan", []byte("original approved saved plan bytes"), 0600)
			write("plan.success.sha256", []byte(fmt.Sprintf("%x\n", sha256.Sum256([]byte("original approved saved plan bytes")))), 0600)
			if err := run(guard, approved); err != nil {
				t.Fatal("approved bytes failed stub-only dispatch")
			}
			if _, err := os.Stat(marker); err != nil {
				t.Fatal("matching approved bytes did not dispatch stub")
			}

			if os.Remove(filepath.Join(dir, "plan.success.sha256")) != nil {
				t.Fatal("remove synthetic success receipt")
			}
			if run(review, "") == nil {
				t.Fatal("plan without successful planning receipt entered review")
			}
			write("plan.success.sha256", []byte(fmt.Sprintf("%x\n", sha256.Sum256([]byte("original approved saved plan bytes")))), 0600)
			write("plan-fixture", bytes.ReplaceAll(planJSON, []byte(fmt.Sprintf("%x", sha1.Sum([]byte(bootstrap)))), []byte("mismatch")), 0600)
			if run(review, "") == nil {
				t.Fatal("provider bootstrap mismatch accepted")
			}
		})
	}
}

func TestDocumentedTerraformProviderSelection(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal("read documented helper")
	}
	_, helpers, ok := strings.Cut(string(raw), "latchlane_tf() {")
	if !ok {
		t.Fatal("missing documented helper")
	}
	helpers, _, _ = strings.Cut("latchlane_tf() {"+helpers, "\n```")
	for _, shell := range []string{"bash", "zsh"} {
		for _, config := range []string{"explicit", "default"} {
			t.Run(shell+"/"+config, func(t *testing.T) {
				if _, err := exec.LookPath(shell); err != nil {
					t.Skip("shell unavailable")
				}
				dir := t.TempDir()
				// Inspect only known synthetic values at the real helper dispatch boundary.
				stub := `#!/bin/sh
test "$1" = version && test "$2" = -json || exit 90
test "${TF_CLI_CONFIG_FILE-unset}" = /dev/null || exit 91
test "${TF_REATTACH_PROVIDERS-unset}" = unset || exit 92
test "$DIGITALOCEAN_TOKEN" = synthetic-credential || exit 93
test "$TF_PLUGIN_CACHE_DIR" = synthetic-cache || exit 94
test "$DIGITALOCEAN_API_URL" = synthetic-api || exit 95
printf '%s\n' '{"terraform_version":"fixture"}'
`
				if os.WriteFile(filepath.Join(dir, "terraform"), []byte(stub), 0700) != nil {
					t.Fatal("write dispatch fixture")
				}
				setup := "unset TF_CLI_CONFIG_FILE\n"
				if config == "explicit" {
					setup = "export TF_CLI_CONFIG_FILE=synthetic-cli-config\n"
				}
				cmd := exec.Command(shell, "-c", helpers+"\n"+setup+`export TF_REATTACH_PROVIDERS=synthetic-reattach
latchlane_tf terraform version -json
helper_status=$?
test "$TF_REATTACH_PROVIDERS" = synthetic-reattach || exit 95
exit "$helper_status"
`)
				cmd.Env = append(os.Environ(), "BASH_ENV=", "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
					"DIGITALOCEAN_TOKEN=synthetic-credential", "TF_PLUGIN_CACHE_DIR=synthetic-cache", "DIGITALOCEAN_API_URL=synthetic-api")
				out, err := cmd.Output()
				if err != nil || strings.TrimSpace(string(out)) != `{"terraform_version":"fixture"}` {
					t.Fatal("provider selection isolation failed at dispatch")
				}
			})
		}
	}
}

func TestDocumentedPulumiPassphraseAndDebugIsolation(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal("read documented helper")
	}
	_, helpers, ok := strings.Cut(string(raw), "latchlane_tf() {")
	if !ok {
		t.Fatal("missing documented helper")
	}
	helpers, _, _ = strings.Cut("latchlane_tf() {"+helpers, "\n```")
	for _, shell := range []string{"bash", "zsh"} {
		for _, inline := range []string{"", "NONSECRET-inline-marker"} {
			t.Run(shell+"/inline-empty="+fmt.Sprint(inline == ""), func(t *testing.T) {
				if _, err := exec.LookPath(shell); err != nil {
					t.Skip("shell unavailable")
				}
				dir := t.TempDir()
				passfile := filepath.Join(dir, "existing passphrase")
				const marker = "NONSECRET-file-marker\n"
				if os.WriteFile(passfile, []byte(marker), 0600) != nil {
					t.Fatal("write synthetic passphrase file")
				}
				const stub = `#!/bin/bash
test "${PULUMI_CONFIG_PASSPHRASE+x}" != x || exit 90
test -z "${!PULUMI_DEBUG_@}" || exit 91
test "$PULUMI_CONFIG_PASSPHRASE_FILE" = "$EXPECTED_FILE" || exit 92
test "$PULUMI_IGNORE_AMBIENT_PLUGINS" = true || exit 99
test "$PULUMI_HOME" = synthetic-home || exit 93
test "$PULUMI_BACKEND_URL" = synthetic-backend || exit 94
test "$STACK" = synthetic-stack || exit 95
test "$LATCHLANE_IAC_INPUTS" = synthetic-inputs || exit 96
test "$ACCOUNT_ID" = synthetic-account || exit 97
test "$DIGITALOCEAN_TOKEN" = synthetic-credential || exit 98
printf '%s\n' "$@"
`
				if os.WriteFile(filepath.Join(dir, "pulumi"), []byte(stub), 0700) != nil {
					t.Fatal("write dispatch fixture")
				}
				cmd := exec.Command(shell, "-c", helpers+`
latchlane_pulumi pulumi stack init --stack "$STACK" --secrets-provider passphrase &&
latchlane_pulumi pulumi config set synthetic NONSECRET --secret --stack "$STACK" &&
latchlane_pulumi pulumi config get synthetic --stack "$STACK" || exit 80
test "${PULUMI_CONFIG_PASSPHRASE+x}" = x && test "$PULUMI_CONFIG_PASSPHRASE" = "$EXPECTED_INLINE" || exit 81
test "$PULUMI_DEBUG_GRPC" = synthetic-trace && test "$PULUMI_DEBUG_PROVIDERS" = synthetic-provider || exit 82
test "$PULUMI_DEBUG_LANGUAGES" = synthetic-language && test "$PULUMI_DEBUG_FUTURE" = synthetic-future || exit 83
test "$PULUMI_CONFIG_PASSPHRASE_FILE" = "$EXPECTED_FILE" || exit 84
test "$PULUMI_IGNORE_AMBIENT_PLUGINS" = false || exit 85
`)
				cmd.Env = append(os.Environ(), "BASH_ENV=", "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
					"PULUMI_CONFIG_PASSPHRASE="+inline, "EXPECTED_INLINE="+inline,
					"PULUMI_CONFIG_PASSPHRASE_FILE="+passfile, "EXPECTED_FILE="+passfile,
					"PULUMI_DEBUG_GRPC=synthetic-trace", "PULUMI_DEBUG_PROVIDERS=synthetic-provider",
					"PULUMI_DEBUG_LANGUAGES=synthetic-language", "PULUMI_DEBUG_FUTURE=synthetic-future",
					"PULUMI_IGNORE_AMBIENT_PLUGINS=false", "PULUMI_HOME=synthetic-home", "PULUMI_BACKEND_URL=synthetic-backend", "STACK=synthetic-stack",
					"LATCHLANE_IAC_INPUTS=synthetic-inputs", "ACCOUNT_ID=synthetic-account", "DIGITALOCEAN_TOKEN=synthetic-credential")
				out, err := cmd.Output()
				const want = "stack\ninit\n--stack\nsynthetic-stack\n--secrets-provider\npassphrase\nconfig\nset\nsynthetic\nNONSECRET\n--secret\n--stack\nsynthetic-stack\nconfig\nget\nsynthetic\n--stack\nsynthetic-stack\n"
				if err != nil || string(out) != want {
					t.Fatal("Pulumi passphrase/debug isolation or retained environment failed at dispatch")
				}
				content, err := os.ReadFile(passfile)
				info, statErr := os.Stat(passfile)
				if err != nil || statErr != nil || string(content) != marker || info.Mode().Perm() != 0600 {
					t.Fatal("existing passphrase file changed")
				}
			})
		}
	}
}
