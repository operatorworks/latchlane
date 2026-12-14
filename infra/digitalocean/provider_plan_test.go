package digitalocean

import (
	"bytes"
	"context"
	"crypto/sha1" // Match the locked provider's StateFunc, not a security binding.
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/operatorworks/latchlane/internal/hubinputs"
)

// Mock plan parity compares full input bytes. This separate regression runs the
// locked real provider to exercise its user_data normalization without apply.
func TestTerraformProviderBootstrapReview(t *testing.T) {
	if os.Getenv("LATCHLANE_TERRAFORM_PARITY") != "1" {
		t.Skip("set LATCHLANE_TERRAFORM_PARITY=1 to enable")
	}
	rawInputs := fixtures(t)["parity_no_alerts"]
	inputs, err := hubinputs.Decode(bytes.NewReader(rawInputs))
	if err != nil {
		t.Fatal("decode public fixture")
	}
	rawSizes, err := os.ReadFile("testdata/size-responses.json")
	if err != nil {
		t.Fatal(err)
	}
	var sizes map[string][]map[string]any
	if json.Unmarshal(rawSizes, &sizes) != nil || len(sizes["default"]) != 1 {
		t.Fatal("decode size fixture")
	}
	size := sizes["default"][0]
	size["slug"], size["regions"] = inputs.Size, []string{inputs.Region}
	response, err := json.Marshal(map[string]any{"sizes": []any{size}})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/v2/sizes?page=1&per_page=200" {
			t.Error("real provider attempted an unexpected request; writes are forbidden")
			http.Error(w, "unexpected request", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(response)
	}))
	defer server.Close()
	module := copyTerraformModule(t)
	storage := t.TempDir()
	if err := os.Chmod(storage, 0700); err != nil {
		t.Fatal(err)
	}
	inputsFile, planFile := filepath.Join(storage, "inputs.tfvars.json"), filepath.Join(storage, "plan")
	if err := os.WriteFile(inputsFile, rawInputs, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	run := func(stdin string, args ...string) []byte {
		t.Helper()
		isolated := terraformCommand(module, args...)
		cmd := exec.CommandContext(ctx, isolated.Path, isolated.Args[1:]...)
		// Keep the shared environment isolation, with private data/backend paths
		// and only a synthetic token and the test server's dynamically bound URL.
		cmd.Env = append(isolated.Env, "TF_DATA_DIR="+filepath.Join(storage, "data"),
			"DIGITALOCEAN_TOKEN=synthetic-no-cloud-token", "DIGITALOCEAN_API_URL="+server.URL,
			"CHECKPOINT_DISABLE=1", "HTTP_PROXY=", "HTTPS_PROXY=", "ALL_PROXY=")
		cmd.Stdin = strings.NewReader(stdin)
		var diagnostics bytes.Buffer
		cmd.Stderr = &diagnostics
		out, err := cmd.Output()
		if err != nil {
			// Raw plans and provider diagnostics stay out of test logs.
			t.Fatalf("isolated real-provider %s failed: %v", args[0], err)
		}
		return out
	}
	run("", "init", "-input=false", "-lockfile=readonly", "-backend-config=path="+filepath.Join(storage, "state"))
	run("", "plan", "-input=false", "-var-file="+inputsFile, "-out="+planFile)
	var plan struct {
		Resources []plannedResource `json:"resource_changes"`
	}
	if json.Unmarshal(run("", "show", "-json", planFile), &plan) != nil {
		t.Fatal("decode saved provider plan")
	}
	var digests []string
	for _, resource := range plan.Resources {
		if resource.Type == "digitalocean_droplet" {
			digest, ok := resource.Change.After["user_data"].(string)
			if !ok {
				t.Fatal("missing provider bootstrap digest")
			}
			digests = append(digests, digest)
		}
	}
	// Decode console's HCL string and the nested JSON string, preserving every
	// bootstrap byte, including the final newline. Never trim console contents.
	var encoded, bootstrap string
	if json.Unmarshal(run("nonsensitive(jsonencode(local.cloud_init))\n", "console", "-var-file="+inputsFile), &encoded) != nil ||
		json.Unmarshal([]byte(encoded), &bootstrap) != nil {
		t.Fatal("decode exact console bootstrap")
	}
	want, _, err := Bootstrap(inputs)
	if err != nil || bootstrap != want {
		t.Fatal("real-provider review bootstrap differs from full-byte shared renderer")
	}
	digest := fmt.Sprintf("%x", sha1.Sum([]byte(bootstrap)))
	if !slices.Equal(digests, []string{digest}) {
		t.Fatal("saved-plan provider SHA-1 does not match exact same-input console bytes")
	}
	textPlan := run("", "show", "-no-color", planFile)
	if !bytes.Contains(textPlan, []byte(digest)) || bytes.Contains(textPlan, []byte("#cloud-config")) {
		t.Fatal("real-provider plan representation changed; revisit bootstrap approval workflow")
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(requests, []string{"GET /v2/sizes?page=1&per_page=200"}) {
		t.Fatal("unexpected real-provider request sequence")
	}
}
