package digitalocean

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/operatorworks/latchlane/internal/hubinputs"
)

func documentedPython(t *testing.T, marker string) string {
	t.Helper()
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal("read procedure")
	}
	_, code, ok := strings.Cut(string(raw), marker+"\n")
	if !ok {
		t.Fatal("missing procedure marker")
	}
	_, delimiter, _ := strings.Cut(marker, "<<'")
	delimiter, _, _ = strings.Cut(delimiter, "'")
	code, _, ok = strings.Cut(code, "\n"+delimiter+"\n")
	if !ok {
		t.Fatal("missing procedure terminator")
	}
	return code
}

// Execute the documented capture and approval boundary with valid, distinct
// snapshots. Pulumi dispatch is always a harmless fixture, including up.
func TestDocumentedPulumiCheckedInputDispatch(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal("read procedure")
	}
	var helpers, capture, guard string
	for _, block := range strings.Split(string(raw), "```sh\n")[1:] {
		block, _, _ = strings.Cut(block, "\n```")
		switch {
		case strings.HasPrefix(block, "latchlane_tf() {"):
			helpers = block
		case strings.Contains(block, "pulumi-review.XXXXXXXX"):
			capture = block
		case strings.HasPrefix(block, ": \"${APPROVED_PULUMI_REVIEW_SHA256:"):
			guard = block
		}
	}
	if helpers == "" || capture == "" || guard == "" {
		t.Fatal("missing executable Pulumi procedure")
	}
	checked := fixtures(t)["parity_no_alerts"]
	inputs, err := hubinputs.Decode(bytes.NewReader(checked))
	if err != nil {
		t.Fatal("decode checked fixture")
	}
	base := netip.MustParsePrefix(inputs.OverlayCIDR)
	address := base.Addr()
	for range 1 << (32 - base.Bits() - 1) {
		address = address.Next()
	}
	inputs.OverlayCIDR = netip.PrefixFrom(address, base.Bits()+1).String()
	alternate, err := json.Marshal(inputs)
	if err != nil {
		t.Fatal("encode alternate fixture")
	}
	if _, err := hubinputs.Decode(bytes.NewReader(alternate)); err != nil || bytes.Equal(checked, alternate) {
		t.Fatal("alternate must be a distinct valid snapshot")
	}
	const urn = "urn:pulumi:fixture::latchlane::digitalocean:index/droplet:Droplet::hub"
	const bootstrap = "#cloud-config\n# NONSECRET complete bootstrap\nruncmd:\n  - complete-command\n\n"
	for _, shell := range []string{"bash", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			if _, err := exec.LookPath(shell); err != nil {
				t.Skip("shell unavailable")
			}
			dir := t.TempDir()
			if os.Chmod(dir, 0700) != nil {
				t.Fatal("protect fixture")
			}
			write := func(name string, data []byte, mode os.FileMode) string {
				t.Helper()
				path := filepath.Join(dir, name)
				if os.WriteFile(path, data, mode) != nil {
					t.Fatal("write private fixture")
				}
				return path
			}
			checkedPath := write("checked snapshot.tfvars.json", checked, 0600)
			alternatePath := write("alternate.tfvars.json", alternate, 0600)
			trace := write("preexisting trace", []byte("NONSECRET trace sentinel\n"), 0644)
			if os.Chmod(trace, 0644) != nil {
				t.Fatal("set preexisting trace mode")
			}
			// Without --show-sames, mimic the CLI's omission of the unchanged hub.
			write("pulumi", []byte(`#!/bin/sh
if [ "${PULUMI_DEBUG_GRPC+x}" = x ]; then
  printf '%s\n' 'NONSECRET out-of-band fixture trace' >> "$PULUMI_DEBUG_GRPC"
  exit 92
fi
test "${PULUMI_CONFIG_PASSPHRASE+x}" != x || exit 93
test "${PULUMI_DEBUG_PROVIDERS+x}" != x || exit 94
test "${PULUMI_DEBUG_LANGUAGES+x}" != x || exit 95
test "$GOFLAGS" = -mod=readonly && test "$GOWORK" = off && test "$GOENV" = off && test "$GO111MODULE" = on || exit 89
test "$GOPROXY" = synthetic-proxy && test "$GOCACHE" = synthetic-cache && test "$GOTOOLCHAIN" = local || exit 88
test "$1" = --cwd || exit 90
operation=$3
printf '%s\n%s\n' "$operation" "$LATCHLANE_IAC_INPUTS" >> "$DISPATCH_LOG"
case "$operation" in
preview)
  test "${PULUMI_ENABLE_STREAMING_JSON_PREVIEW-unset}" = unset || {
    printf '%s\n' '{"event":"fixture"}' '{"event":"fixture"}'
    exit 0
  }
  for arg do
    if [ "$arg" = --show-sames ]; then
      cat "$PREVIEW_FIXTURE"
      exit 0
    fi
  done
  printf '%s\n' '{"steps":[],"changeSummary":{"update":1}}'
  ;;
up) exit 0 ;;
*) exit 91 ;;
esac
`), 0700)
			preview := filepath.Join(dir, "fixture.json")
			protectedJSON(t, preview, map[string]any{
				"steps": []any{
					map[string]any{"urn": urn, "op": "same", "newState": map[string]any{
						"urn": urn, "type": "digitalocean:index/droplet:Droplet", "custom": true,
						"inputs": map[string]any{"userData": bootstrap}}},
					map[string]any{"urn": "urn:pulumi:fixture::latchlane::digitalocean:index/firewall:Firewall::hub", "op": "update"},
				}, "changeSummary": map[string]int{"same": 1, "update": 1},
			})
			log := filepath.Join(dir, "dispatch.log")
			env := append(os.Environ(), "GOFLAGS=-overlay=synthetic-overlay -mod=mod", "GOWORK=synthetic-workspace", "GOENV="+write("private-goenv", []byte("GOFLAGS=-overlay=synthetic-persisted-overlay\n"), 0600), "GO111MODULE=off",
				"GOPROXY=synthetic-proxy", "GOCACHE=synthetic-cache", "GOTOOLCHAIN=local",
				"PULUMI_ENABLE_STREAMING_JSON_PREVIEW=true", "BASH_ENV=", "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"PULUMI_DEBUG_GRPC="+trace, "PULUMI_DEBUG_PROVIDERS=synthetic-provider", "PULUMI_DEBUG_LANGUAGES=synthetic-language", "PULUMI_CONFIG_PASSPHRASE=",
				"WORKDIR="+dir, "PULUMI_DIR="+dir, "LATCHLANE_IAC_INPUTS="+alternatePath, "ALTERNATE="+alternatePath,
				"SOURCE_SHA="+strings.Repeat("a", 40), "INPUTS_SHA256="+fmt.Sprintf("%x", sha256.Sum256(checked)),
				"STACK=fixture", "ACCOUNT_ID=NONSECRET-account", "PULUMI_BACKEND_URL=file:fixture", "PULUMI_HUB_URN="+urn,
				"DISPATCH_LOG="+log, "PREVIEW_FIXTURE="+preview)
			run := func(block, path, review, approved string) error {
				t.Helper()
				cmd := exec.Command(shell, "-c", helpers+"\n"+block+`
procedure_status=$?
test "$GOFLAGS" = '-overlay=synthetic-overlay -mod=mod' && test "$GOWORK" = synthetic-workspace && test "$GO111MODULE" = off || exit 94
test "$GOENV" = "$EXPECTED_GOENV" || exit 93
test "$LATCHLANE_IAC_INPUTS" = "$ALTERNATE" || exit 98
test "$PULUMI_DEBUG_GRPC" = "$EXPECTED_TRACE" || exit 97
test "$PULUMI_DEBUG_PROVIDERS" = synthetic-provider && test "$PULUMI_DEBUG_LANGUAGES" = synthetic-language || exit 96
test "${PULUMI_CONFIG_PASSPHRASE+x}" = x && test -z "$PULUMI_CONFIG_PASSPHRASE" || exit 95
exit "$procedure_status"
`)
				cmd.Env = append(env, "INPUTS="+path, "PULUMI_REVIEW="+review, "APPROVED_PULUMI_REVIEW_SHA256="+approved, "EXPECTED_TRACE="+trace, "EXPECTED_GOENV="+filepath.Join(dir, "private-goenv"))
				return cmd.Run() // Keep fixture payloads and diagnostics private.
			}
			for _, path := range []string{"", filepath.Base(checkedPath)} {
				if run(capture, path, "", "") == nil {
					t.Fatal("nonabsolute capture path accepted")
				}
			}
			if _, err := os.Stat(log); !os.IsNotExist(err) {
				t.Fatal("nonabsolute capture path dispatched")
			}
			if run(capture, checkedPath, "", "") != nil {
				t.Fatal("firewall-only capture failed")
			}
			reviews, err := filepath.Glob(filepath.Join(dir, "pulumi-review.*"))
			if err != nil || len(reviews) != 1 {
				t.Fatal("missing unique review")
			}
			review := reviews[0]
			for _, name := range []string{"preview.json", "preview.stderr", "cloud-init.yaml", "review.json"} {
				info, err := os.Stat(filepath.Join(review, name))
				if err != nil || info.Mode().Perm() != 0600 {
					t.Fatal("missing or unprotected capture")
				}
			}
			captured, err := os.ReadFile(filepath.Join(review, "cloud-init.yaml"))
			if err != nil || string(captured) != bootstrap {
				t.Fatal("maintenance capture lost complete bootstrap")
			}
			receipt, err := os.ReadFile(filepath.Join(review, "review.json"))
			if err != nil {
				t.Fatal("missing maintenance receipt")
			}
			approved := fmt.Sprintf("%x", sha256.Sum256(receipt))
			for _, path := range []string{"", filepath.Base(checkedPath), alternatePath} {
				if run(guard, path, review, approved) == nil {
					t.Fatal("unchecked update path accepted")
				}
			}
			before, err := os.ReadFile(log)
			if err != nil || string(before) != "preview\n"+checkedPath+"\n" {
				t.Fatal("preview did not use checked path or rejected update dispatched")
			}
			if run(guard, checkedPath, review, approved) != nil {
				t.Fatal("approved maintenance failed stub dispatch")
			}
			after, err := os.ReadFile(log)
			if err != nil || string(after) != string(before)+"up\n"+checkedPath+"\n" {
				t.Fatal("guarded update did not use checked path")
			}
			traceBytes, err := os.ReadFile(trace)
			info, statErr := os.Stat(trace)
			if err != nil || statErr != nil || string(traceBytes) != "NONSECRET trace sentinel\n" || info.Mode().Perm() != 0644 {
				t.Fatal("out-of-band trace destination changed")
			}
		})
	}
}

func TestDocumentedPulumiBackendSetup(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal("read procedure")
	}
	var setup string
	for _, block := range strings.Split(string(raw), "```sh\n")[1:] {
		block, _, _ = strings.Cut(block, "\n```")
		if strings.Contains(block, "<<'PYBACKEND'") {
			setup = block
		}
	}
	if setup == "" {
		t.Fatal("missing explicit backend setup")
	}
	for _, shell := range []string{"bash", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			if _, err := exec.LookPath(shell); err != nil {
				t.Skip("shell unavailable")
			}
			dir := t.TempDir()
			run := func(path string) ([]byte, error) {
				t.Helper()
				cmd := exec.Command(shell, "-c", setup+`
setup_status=$?
test "$setup_status" = 0 || exit "$setup_status"
python3 -c 'import os; print(os.environ["PULUMI_BACKEND_URL"])'
`)
				cmd.Env = append(os.Environ(), "BASH_ENV=", "PULUMI_BACKEND_DIR="+path)
				return cmd.Output()
			}
			physical, err := filepath.EvalSymlinks(dir)
			if err != nil {
				t.Fatal("resolve fixture directory")
			}
			fresh := filepath.Join(dir, "new backend # with spaces λ")
			out, err := run(fresh)
			info, statErr := os.Stat(fresh)
			want := (&url.URL{Scheme: "file", Path: filepath.Join(physical, filepath.Base(fresh))}).String() + "\n"
			if err != nil || statErr != nil || !info.IsDir() || info.Mode().Perm() != 0700 || string(out) != want {
				t.Fatal("fresh backend was not created privately with its exact exported file URL")
			}
			existing := filepath.Join(dir, "unrelated storage")
			if os.Mkdir(existing, 0700) != nil || os.Chmod(existing, 0755) != nil {
				t.Fatal("prepare existing storage")
			}
			file := filepath.Join(existing, "sentinel")
			if os.WriteFile(file, []byte("NONSECRET storage sentinel"), 0600) != nil {
				t.Fatal("write sentinel")
			}
			link := filepath.Join(dir, "storage link")
			if os.Symlink(existing, link) != nil {
				t.Fatal("create fixture symlink")
			}
			for _, path := range []string{fresh, existing, file, link, filepath.Join(dir, "absent", "backend"), "relative backend"} {
				if out, err := run(path); err == nil || len(out) != 0 {
					t.Fatal("invalid or existing backend accepted")
				}
			}
			// A symlink followed by .. must bind the URL to the same physical
			// directory that mkdir creates, without adopting lexical storage.
			if os.Mkdir(filepath.Join(physical, "actual"), 0700) != nil || os.Mkdir(filepath.Join(physical, "actual", "child"), 0700) != nil {
				t.Fatal("prepare physical parent")
			}
			alias := filepath.Join(physical, "alias")
			if os.Symlink(filepath.Join(physical, "actual", "child"), alias) != nil {
				t.Fatal("prepare physical alias")
			}
			foreign := filepath.Join(physical, "backend")
			if os.Mkdir(foreign, 0755) != nil || os.Chmod(foreign, 0755) != nil || os.WriteFile(filepath.Join(foreign, "sentinel"), []byte("NONSECRET foreign storage"), 0600) != nil {
				t.Fatal("prepare lexical storage")
			}
			before, err := os.Stat(foreign)
			sentinelBefore, sentinelErr := os.Stat(filepath.Join(foreign, "sentinel"))
			if err != nil || sentinelErr != nil {
				t.Fatal("stat foreign storage")
			}
			out, err = run(alias + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "backend")
			intended := filepath.Join(physical, "actual", "backend")
			created, createdErr := os.Stat(intended)
			if err != nil || createdErr != nil || !created.IsDir() || created.Mode().Perm() != 0700 || string(out) != (&url.URL{Scheme: "file", Path: intended}).String()+"\n" {
				t.Fatal("backend URL does not bind private physical directory")
			}
			after, err := os.Stat(foreign)
			sentinelAfter, sentinelErr := os.Stat(filepath.Join(foreign, "sentinel"))
			entries, entriesErr := os.ReadDir(foreign)
			foreignBytes, bytesErr := os.ReadFile(filepath.Join(foreign, "sentinel"))
			if err != nil || sentinelErr != nil || entriesErr != nil || bytesErr != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || !os.SameFile(sentinelBefore, sentinelAfter) || sentinelBefore.Mode() != sentinelAfter.Mode() || len(entries) != 1 || entries[0].Name() != "sentinel" || string(foreignBytes) != "NONSECRET foreign storage" {
				t.Fatal("physical setup changed unrelated lexical storage")
			}
			info, err = os.Stat(existing)
			content, readErr := os.ReadFile(file)
			if err != nil || readErr != nil || info.Mode().Perm() != 0755 || string(content) != "NONSECRET storage sentinel" {
				t.Fatal("existing storage permissions or bytes changed")
			}
		})
	}
}

func protectedJSON(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil || os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("write protected fixture")
	}
}

func runProcedure(code string, args ...string) error {
	// No payload or raw diagnostics reach the test log.
	return exec.Command("bash", append([]string{"-c", "umask 077\nexec python3 \"$@\"", "procedure", "-c", code}, args...)...).Run()
}

func TestDocumentedTerraformReviewActions(t *testing.T) {
	code := documentedPython(t, "  python3 - \"$REVIEW\" \"$PLAN\" <<'PY'")
	const bootstrap = "# NONSECRET synthetic bootstrap\n\n"
	digest := fmt.Sprintf("%x", sha1.Sum([]byte(bootstrap)))
	for _, scenario := range []string{"create", "replace", "reverse replacement", "update", "no-op", "delete", "missing after", "create null", "delete object", "delete missing before", "unknown", "missing actions", "duplicate", "missing hub", "wrong type", "wrong mode", "digest mismatch", "unknown bootstrap", "changed plan"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			if os.Chmod(dir, 0700) != nil {
				t.Fatal("protect fixture")
			}
			saved := filepath.Join(dir, "saved.tfplan")
			if os.WriteFile(saved, []byte("NONSECRET saved-plan fixture"), 0600) != nil {
				t.Fatal("write plan fixture")
			}
			hash := sha256.Sum256([]byte("NONSECRET saved-plan fixture"))
			if os.WriteFile(filepath.Join(dir, "plan.sha256"), []byte(fmt.Sprintf("%x\n", hash)), 0600) != nil {
				t.Fatal("write receipt")
			}
			encoded, _ := json.Marshal(bootstrap)
			protectedJSON(t, filepath.Join(dir, "console.json"), string(encoded))
			change := map[string]any{"actions": []string{"create"}, "after": map[string]any{"user_data": digest}}
			hub := map[string]any{"address": "digitalocean_droplet.hub", "type": "digitalocean_droplet", "mode": "managed", "change": change}
			resources := []any{hub}
			accepted := true
			switch scenario {
			case "replace":
				change["actions"] = []string{"delete", "create"}
			case "reverse replacement":
				change["actions"] = []string{"create", "delete"}
			case "update", "no-op":
				change["actions"] = []string{scenario}
			case "delete", "delete object", "delete missing before":
				change["actions"], change["after"], change["before"] = []string{"delete"}, nil, map[string]any{"id": "NONSECRET fixture"}
				if scenario == "delete object" {
					change["after"] = map[string]any{}
					accepted = false
				}
				if scenario == "delete missing before" {
					delete(change, "before")
					accepted = false
				}
			case "missing after":
				delete(change, "after")
				accepted = false
			case "create null":
				change["after"] = nil
				accepted = false
			case "unknown":
				change["actions"] = []string{"read"}
				accepted = false
			case "missing actions":
				delete(change, "actions")
				accepted = false
			case "duplicate":
				resources = append(resources, hub)
				accepted = false
			case "missing hub":
				resources = nil
				accepted = false
			case "wrong type":
				hub["type"] = "unexpected"
				accepted = false
			case "wrong mode":
				hub["mode"] = "data"
				accepted = false
			case "digest mismatch":
				change["after"] = map[string]any{"user_data": "mismatch"}
				accepted = false
			case "unknown bootstrap":
				change["after_unknown"] = map[string]any{"user_data": true}
				accepted = false
			case "changed plan":
				if os.WriteFile(saved, []byte("NONSECRET changed plan"), 0600) != nil {
					t.Fatal("change fixture")
				}
				accepted = false
			}
			protectedJSON(t, filepath.Join(dir, "plan.json"), map[string]any{"resource_changes": resources})
			if (runProcedure(code, dir, saved) == nil) != accepted {
				t.Fatal("incorrect documented Terraform review decision")
			}
			raw, err := os.ReadFile(filepath.Join(dir, "cloud-init.yaml"))
			if accepted && scenario != "delete" {
				if err != nil || string(raw) != bootstrap {
					t.Fatal("bootstrap byte preservation failed")
				}
			} else if !os.IsNotExist(err) {
				t.Fatal("failed or delete-only review published bootstrap")
			}
		})
	}
}

func TestDocumentedPulumiCompletePreviewReview(t *testing.T) {
	capture := documentedPython(t, "  python3 - \"$PULUMI_REVIEW\" \"$INPUTS\" <<'PYPULUMI'")
	guard := documentedPython(t, "python3 - \"$PULUMI_REVIEW\" \"$INPUTS\" \"$APPROVED_PULUMI_REVIEW_SHA256\" <<'PYPULUMIGUARD' &&")
	const urn = "urn:pulumi:fixture::latchlane::digitalocean:index/droplet:Droplet::hub"
	const kind = "digitalocean:index/droplet:Droplet"
	const bootstrap = "#cloud-config\n# NONSECRET bootstrap\nruncmd:\n  - complete-command\n\n"
	for _, scenario := range []string{"valid", "changed command", "missing hub", "duplicate", "wrong urn", "wrong type", "wrong custom", "missing inputs", "unknown bootstrap", "delete", "changed inputs"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			if os.Chmod(dir, 0700) != nil {
				t.Fatal("protect fixture")
			}
			inputs := filepath.Join(dir, "inputs.json")
			inputBytes := []byte("NONSECRET checked input snapshot")
			if os.WriteFile(inputs, inputBytes, 0600) != nil {
				t.Fatal("write inputs")
			}
			for k, v := range map[string]string{"SOURCE_SHA": strings.Repeat("a", 40), "INPUTS_SHA256": fmt.Sprintf("%x", sha256.Sum256(inputBytes)), "STACK": "fixture", "ACCOUNT_ID": "NONSECRET-account", "PULUMI_BACKEND_URL": "file:fixture", "PULUMI_HUB_URN": urn} {
				t.Setenv(k, v)
			}
			state := map[string]any{"type": kind, "urn": urn, "custom": true, "inputs": map[string]any{"userData": bootstrap}}
			hub := map[string]any{"urn": urn, "op": "create", "newState": state}
			steps := []any{hub}
			accepted := scenario == "valid" || scenario == "changed command"
			want := bootstrap
			switch scenario {
			case "changed command":
				want = strings.ReplaceAll(bootstrap, "complete-command", "different-command")
				state["inputs"] = map[string]any{"userData": want}
			case "missing hub":
				steps = nil
			case "duplicate":
				steps = append(steps, hub)
			case "wrong urn":
				hub["urn"] = urn + "other"
			case "wrong type":
				state["type"] = "unexpected"
			case "wrong custom":
				state["custom"] = false
			case "missing inputs":
				delete(state, "inputs")
			case "unknown bootstrap":
				state["inputs"] = map[string]any{"userData": map[string]any{"unknown": true}}
			case "delete":
				hub["op"] = "delete"
				delete(hub, "newState")
			case "changed inputs":
				if os.WriteFile(inputs, []byte("NONSECRET changed inputs"), 0600) != nil {
					t.Fatal("change inputs")
				}
			}
			protectedJSON(t, filepath.Join(dir, "preview.json"), map[string]any{"steps": steps, "changeSummary": map[string]int{"create": 1}})
			if (runProcedure(capture, dir, inputs) == nil) != accepted {
				t.Fatal("incorrect evaluated-preview decision")
			}
			if !accepted {
				if _, err := os.Lstat(filepath.Join(dir, "review.json")); !os.IsNotExist(err) {
					t.Fatal("failed review published receipt")
				}
				return
			}
			raw, err := os.ReadFile(filepath.Join(dir, "cloud-init.yaml"))
			if err != nil || string(raw) != want {
				t.Fatal("evaluated bootstrap bytes not preserved")
			}
			receipt, err := os.ReadFile(filepath.Join(dir, "review.json"))
			if err != nil {
				t.Fatal("read receipt")
			}
			approved := fmt.Sprintf("%x", sha256.Sum256(receipt))
			if runProcedure(guard, dir, inputs, approved) != nil {
				t.Fatal("valid approval rejected")
			}
			for _, name := range []string{"preview.json", "cloud-init.yaml", "review.json"} {
				path := filepath.Join(dir, name)
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != 0600 {
					t.Fatal("unprotected capture")
				}
				original, err := os.ReadFile(path)
				if err != nil {
					t.Fatal("read capture")
				}
				if os.WriteFile(path, append(original, ' '), 0600) != nil {
					t.Fatal("change capture")
				}
				if runProcedure(guard, dir, inputs, approved) == nil {
					t.Fatal("changed capture passed approval")
				}
				if os.WriteFile(path, original, 0600) != nil {
					t.Fatal("restore fixture")
				}
			}
			for _, name := range []string{"SOURCE_SHA", "STACK", "ACCOUNT_ID", "PULUMI_BACKEND_URL", "PULUMI_HUB_URN", "INPUTS_SHA256"} {
				original := os.Getenv(name)
				t.Setenv(name, original+"changed")
				if runProcedure(guard, dir, inputs, approved) == nil {
					t.Fatal("changed binding passed approval")
				}
				t.Setenv(name, original)
			}
			if os.WriteFile(inputs, []byte("NONSECRET modified snapshot"), 0600) != nil {
				t.Fatal("change snapshot")
			}
			if runProcedure(guard, dir, inputs, approved) == nil {
				t.Fatal("changed inputs passed approval")
			}
		})
	}
}

func TestDocumentedPulumiDriftPreview(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal("read procedure")
	}
	var procedure string
	for _, block := range strings.Split(string(raw), "```sh\n")[1:] {
		block, _, _ = strings.Cut(block, "\n```")
		if strings.Contains(block, "pulumi-drift.XXXXXXXX") {
			procedure = block
		}
	}
	if procedure == "" {
		t.Fatal("missing drift preview procedure")
	}
	for _, shell := range []string{"bash", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			if _, err := exec.LookPath(shell); err != nil {
				t.Skip("shell unavailable")
			}
			work := t.TempDir()
			for _, status := range []string{"0", "1"} {
				cmd := exec.Command(shell, "-c", `
latchlane_pulumi() {
 test "$#" -eq 8 && test "$1" = pulumi && test "$2" = --cwd &&
 test "$3" = "$PULUMI_DIR" && test "$4" = refresh &&
 test "$5" = --preview-only && test "$6" = --diff &&
 test "$7" = --stack && test "$8" = "$STACK" || return 93
 printf '%s\n' 'PRIVATE fixture diff'
 printf '%s\n' 'PRIVATE fixture diagnostic' >&2
 return "$FIXTURE_STATUS"
}
`+procedure)
				cmd.Env = append(os.Environ(), "WORKDIR="+work, "PULUMI_DIR="+work, "STACK=fixture", "FIXTURE_STATUS="+status)
				output, err := cmd.CombinedOutput()
				if status == "0" && (err != nil || len(output) != 0) {
					t.Fatal("read-only drift check failed or exposed output")
				}
				if status == "1" && (err == nil || string(output) != "Pulumi drift check failed; STOP for private review.\n") {
					t.Fatal("drift failure did not stop with fixed public output")
				}
			}
			attempts, err := filepath.Glob(filepath.Join(work, "pulumi-drift.*"))
			if err != nil || len(attempts) != 2 {
				t.Fatal("drift checks reused attempt storage")
			}
			for _, attempt := range attempts {
				info, err := os.Stat(attempt)
				if err != nil || info.Mode().Perm() != 0700 {
					t.Fatal("unprotected drift directory")
				}
				for _, name := range []string{"refresh.stdout", "refresh.stderr"} {
					info, err := os.Stat(filepath.Join(attempt, name))
					if err != nil || info.Mode().Perm() != 0600 || info.Size() == 0 {
						t.Fatal("unprotected or missing private diagnostic")
					}
				}
			}
		})
	}
}
