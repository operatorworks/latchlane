package digitalocean

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func documentedPlanBlocks(t *testing.T) (string, string) {
	t.Helper()
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal("read documented plan")
	}
	var helpers, plan string
	for _, block := range strings.Split(string(raw), "```sh\n")[1:] {
		block, _, _ = strings.Cut(block, "\n```")
		if strings.HasPrefix(block, "latchlane_tf() {") {
			helpers = block
		}
		if strings.HasPrefix(block, "latchlane_tf latchlane infra validate") && strings.Contains(block, " plan -json ") {
			plan = block
		}
	}
	if helpers == "" || plan == "" {
		t.Fatal("missing documented plan capture")
	}
	return helpers, plan
}

// Execute the exact documented boundary. Payloads and diagnostic bodies never
// reach test logs; the fixture canary is deliberately nonsecret.
func checkPlanCapture(t *testing.T, shell, dir string, env []string, scenario string, real bool) {
	t.Helper()
	helpers, block := documentedPlanBlocks(t)
	attempt, err := os.MkdirTemp(dir, "plan-")
	if err != nil {
		t.Fatal("create private attempt")
	}
	plan := filepath.Join(attempt, "saved.tfplan")
	run := func() ([]byte, error) {
		cmd := exec.Command(shell, "-c", helpers+"\n"+block)
		cmd.Env = append(env, "PLAN_DIR="+attempt, "PLAN="+plan, "SCENARIO="+scenario, "PREFLIGHT_MARKER="+filepath.Join(attempt, "validated"))
		return cmd.CombinedOutput()
	}
	public, err := run()
	success := scenario == "success"
	if (err == nil) != success {
		t.Fatal("documented plan status incorrect")
	}
	if !success {
		exit, ok := err.(*exec.ExitError)
		if !ok || exit.ExitCode() != 1 {
			t.Fatal("failed plan did not return status 1")
		}
	}
	const canary = "NONSECRET_AUTHORIZATION_REFLECTION_CANARY"
	if bytes.Contains(public, []byte(canary)) {
		t.Fatal("provider body escaped private capture")
	}
	lookup := bytes.Contains(public, []byte("size lookup"))
	budget := bytes.Contains(public, []byte("budget precondition"))
	if lookup != (scenario == "lookup") || budget != (scenario == "budget") {
		t.Fatalf("lookup, budget and unknown statuses not distinct for %s (lookup=%t budget=%t)", scenario, lookup, budget)
	}
	raw, readErr := os.ReadFile(filepath.Join(attempt, "plan.jsonl"))
	if readErr != nil || (scenario == "lookup" && !bytes.Contains(raw, []byte(canary))) {
		t.Fatal("private raw diagnostics missing")
	}
	if _, err := os.Stat(filepath.Join(attempt, "plan.success.sha256")); success != (err == nil) {
		t.Fatal("failed plan received success receipt")
	}
	if success {
		saved, err := os.ReadFile(plan)
		if err != nil || len(saved) == 0 {
			t.Fatal("complete successful plan missing")
		}
	}
	entries, err := os.ReadDir(attempt)
	if err != nil {
		t.Fatal("read private attempt")
	}
	before := make(map[string][]byte)
	for _, entry := range entries {
		path := filepath.Join(attempt, entry.Name())
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("plan capture file not owner-only")
		}
		before[entry.Name()], err = os.ReadFile(path)
		if err != nil {
			t.Fatal("read private capture")
		}
	}
	info, err := os.Stat(attempt)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("plan directory not owner-only")
	}
	if !real {
		// The stub intentionally leaves a failed plan, as the real CLI may do.
		// Reusing any attempt must fail without changing earlier bytes.
		if _, err := run(); err == nil {
			t.Fatal("reused plan attempt accepted")
		}
		for name, original := range before {
			current, err := os.ReadFile(filepath.Join(attempt, name))
			if err != nil || !bytes.Equal(original, current) {
				t.Fatal("earlier attempt overwritten")
			}
		}
	}
}

func TestDocumentedTerraformPlanCapture(t *testing.T) {
	for _, shell := range []string{"bash", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			if _, err := exec.LookPath(shell); err != nil {
				t.Skip("shell unavailable")
			}
			dir := t.TempDir()
			for name, script := range map[string]string{
				"latchlane": `#!/bin/sh
umask 077
test "$#" = 5 && test "$1" = infra && test "$2" = validate && test "$3" = --inputs-file && test "$4" = "$INPUTS" && test "$5" = --json || exit 91
test "$TF_WORKSPACE" = default && test "${TF_VAR_size-unset}" = unset || exit 92
printf '%s\n' validated > "$PREFLIGHT_MARKER"
`,
				"terraform": `#!/bin/sh
test -f "$PREFLIGHT_MARKER" || exit 91
test "$#" = 6 && test "$1" = "-chdir=$TF_DIR" && test "$2" = plan && test "$3" = -json && test "$4" = -input=false && test "$5" = "-var-file=$INPUTS" && test "$6" = "-out=$PLAN" || exit 92
test "$TF_WORKSPACE" = default && test "${TF_VAR_size-unset}" = unset && test "${TF_CLI_ARGS-unset}" = unset && test "${TF_LOG-unset}" = unset || exit 93
for arg do case "$arg" in -out=*) plan=${arg#-out=} ;; esac; done
printf '%s\n' 'NONSECRET complete saved plan' > "$plan"
cat "$FIXTURE_DIR/$SCENARIO.jsonl"
printf '%s\n' 'NONSECRET private stderr' >&2
test "$SCENARIO" = success
`,
			} {
				if os.WriteFile(filepath.Join(dir, name), []byte(script), 0700) != nil {
					t.Fatal("write command fixture")
				}
			}
			for _, scenario := range []string{"lookup", "budget", "unknown", "malformed", "wrong-address", "wrong-context", "malformed-type", "mixed-malformed", "success"} {
				payload := "{malformed\n"
				if scenario != "malformed" {
					address, summary := "data.digitalocean_sizes.hub", "lookup failure"
					if scenario == "budget" || scenario == "wrong-address" || scenario == "wrong-context" {
						address, summary = "digitalocean_tag.hub", "Resource precondition failed"
					}
					if scenario == "wrong-address" || scenario == "unknown" {
						address = "unexpected"
					}
					raw, err := json.Marshal(map[string]any{"type": "diagnostic", "diagnostic": map[string]any{
						"severity": "error", "address": address, "summary": summary, "detail": "NONSECRET_AUTHORIZATION_REFLECTION_CANARY",
						"range": map[string]any{"filename": "main.tf"}, "snippet": map[string]any{"context": `resource "digitalocean_tag" "hub"`}}})
					if err != nil {
						t.Fatal("encode diagnostic fixture")
					}
					payload = string(raw) + "\n"
					if scenario == "wrong-context" {
						payload = strings.ReplaceAll(payload, "main.tf", "unexpected.tf")
					}
					if scenario == "malformed-type" {
						payload = "[]\n"
					}
					if scenario == "mixed-malformed" {
						payload += "{}\n"
					}
					if scenario == "success" {
						payload = "{\"type\":\"change_summary\"}\n"
					}
				}
				if os.WriteFile(filepath.Join(dir, scenario+".jsonl"), []byte(payload), 0600) != nil {
					t.Fatal("write diagnostic fixture")
				}
				env := append(os.Environ(), "BASH_ENV=", "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
					"TF_VAR_size=hostile-size", "TF_CLI_ARGS=hostile-options", "TF_LOG=hostile-debug", "FIXTURE_DIR="+dir, "WORKDIR="+dir, "TF_DIR="+dir, "INPUTS="+filepath.Join(dir, "inputs.tfvars.json"))
				checkPlanCapture(t, shell, dir, env, scenario, false)
			}
		})
	}
}

func TestDocumentedTerraformRealProviderDiagnostics(t *testing.T) {
	if os.Getenv("LATCHLANE_TERRAFORM_PARITY") != "1" {
		t.Skip("set LATCHLANE_TERRAFORM_PARITY=1 to enable")
	}
	rawInputs := fixtures(t)["parity_no_alerts"]
	var inputs map[string]any
	var sizes map[string][]map[string]any
	rawSizes, err := os.ReadFile("testdata/size-responses.json")
	if err != nil || json.Unmarshal(rawInputs, &inputs) != nil || json.Unmarshal(rawSizes, &sizes) != nil {
		t.Fatal("decode provider fixture")
	}
	healthyPrice := sizes["default"][0]["price_monthly"]
	var mu sync.Mutex
	scenario := "lookup"
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/v2/sizes?page=1&per_page=200" {
			t.Error("unexpected provider request; writes forbidden")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		requests++
		w.Header().Set("Content-Type", "application/json")
		if scenario == "lookup" {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "forbidden", "message": r.Header.Get("Authorization")})
			return
		}
		size := sizes["default"][0]
		size["slug"], size["regions"] = inputs["size"], []any{inputs["region"]}
		if scenario == "budget" {
			size["price_monthly"] = inputs["max_monthly_usd"].(float64) + 1
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"sizes": []any{size}})
	}))
	defer server.Close()
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("protect provider storage")
	}
	binary := filepath.Join(dir, "latchlane")
	if exec.Command("go", "build", "-o", binary, "../../cmd/latchlane").Run() != nil {
		t.Fatal("build actual strict preflight")
	}
	inputFile := filepath.Join(dir, "inputs.tfvars.json")
	if os.WriteFile(inputFile, rawInputs, 0600) != nil {
		t.Fatal("write checked fixture")
	}
	module := copyTerraformModule(t)
	isolated := terraformCommand(module, "init", "-input=false", "-lockfile=readonly", "-backend-config=path="+filepath.Join(dir, "state"))
	env := append(isolated.Env, "BASH_ENV=", "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"TF_DATA_DIR="+filepath.Join(dir, "data"), "TF_DIR="+module, "WORKDIR="+dir, "INPUTS="+inputFile,
		"DIGITALOCEAN_TOKEN=NONSECRET_AUTHORIZATION_REFLECTION_CANARY", "DIGITALOCEAN_API_URL="+server.URL,
		"CHECKPOINT_DISABLE=1", "HTTP_PROXY=", "HTTPS_PROXY=", "ALL_PROXY=")
	isolated.Env = env
	if isolated.Run() != nil {
		t.Fatal("initialize locked real provider")
	}
	for _, name := range []string{"lookup", "budget", "success"} {
		mu.Lock()
		scenario = name
		if name == "success" {
			sizes["default"][0]["price_monthly"] = healthyPrice
		}
		mu.Unlock()
		checkPlanCapture(t, "bash", dir, env, name, true)
	}
	mu.Lock()
	defer mu.Unlock()
	if requests != 3 {
		t.Fatalf("unexpected GET count: %d", requests)
	}
}
