# DigitalOcean solo hub

Use one deployment engine and separate external state per target. In `new` mode,
both engines create a dedicated tag,
Ed25519 SSH key registration, IPv4 firewall, Ubuntu Droplet, and optional disk
and memory alerts. Both consume the public JSON produced by
`latchlane infra prepare` and render the same cloud-init policy.

`target=existing` performs only an ID lookup with five string outputs and zero
managed resources. It never changes backups, attributes, tags, key registrations
or firewall attachments. Its empty `firewall_id` denotes no managed firewall.
Follow [existing hub](../../docs/existing-droplet-hub.md) for GET-only firewall
coverage/preflight and the separate owner installer. Do not import resources or
change a deployed target mode. Extra tags are new-only; dedicated tag selectors
for the managed firewall/alerts stay unchanged, while external tag selectors
require operator review.

Existing-host owner sudo, root staging and firewall reconciliation follow the
[canonical existing-host procedure](../../docs/existing-droplet-hub.md#read-only-cloud-and-host-preflight).

## Prepare an external working copy

Set `SOURCE_SHA` to the reviewed commit and `WORKDIR` to a new absolute 0700
directory outside Git. Keep the archive, inputs and plan together for review.

```sh
umask 077
git archive "$SOURCE_SHA" | tar -x -C "$WORKDIR"
TF_DIR="$WORKDIR/infra/digitalocean/terraform"
PULUMI_DIR="$WORKDIR/infra/digitalocean/pulumi"
```

Copy the generated public inputs to an owner-only file for this deployment
preserving the `.tfvars.json` suffix, and set `INPUTS` to that absolute path.
Before any planning, require the snapshot's exact `overlay_cidr` string to equal
`overlay_cidr` from the active CLI `peer list --json`; a hub-address comparison
alone cannot distinguish different prefix lengths with the same network base.
Bind this checked snapshot to the input digest, reviewed source and account.
Record its SHA-256 before validation and planning; recheck it when reviewing
the plan and before approval and apply. Keep this file and the reviewed source
immutable through validation, planning, console rendering, approval and apply,
and use the reviewed CLI. Supply credentials
privately
through the provider environment or a credential manager. Verify the account,
SSH egress, VPC route overlap, key ownership, size availability and cost before
approving deployment. Both engines omit `vpc_uuid`, so the
[Droplet API](https://docs.digitalocean.com/reference/api/reference/droplets/)
uses the account's regional default VPC. Identify and check that actual default
for the selected region before setting the immutable overlay, and recheck it
before approval or deployment of every new or replacement Droplet. A custom
VPC check does not establish this default's safety. For an existing hub, check
its actual attached VPC routes. Before a fresh new-target deployment, confirm that the
account-wide tag matching the chosen hub name does not already exist. If it exists, stop for
operator reconciliation. Keep that tag exclusive to this hub. A key already
registered to the account may need an operator-led reconciliation. The distinct owner SSH identity has full repair administration; the routine
admin key is restricted to fixed wrapper verbs. New preparation requires both keys.

For Pulumi, explicitly set `STACK` to a nonempty, reviewed stack identity
appropriate to the chosen backend (fully qualified where appropriate). Record
it with the project, backend, account, source and input SHA-256. Use that same
value for every lifecycle command; never inherit an unrelated/current selected
stack silently. Before proceeding, require:

```sh
: "${STACK:?Set the reviewed Pulumi stack identity explicitly}"
```

Define these command helpers in your current zsh or Bash shell before using
any lifecycle command below. Each invokes an explicit Bash subprocess with
quoted arguments and leaves the parent environment unchanged. Terraform always
selects the `default` workspace and removes inherited variable, CLI argument,
and debug logging overrides. It disables CLI configuration and provider reattachment
so provider selection follows the dependency lock. Pulumi removes inherited
confirmation and command option overrides, including `PULUMI_SKIP_CONFIRMATIONS`
and all `PULUMI_OPTION_*`. It clears all `PULUMI_DEBUG_*` to prevent external
RPC attachment and out-of-band debug traces, and removes inline
`PULUMI_CONFIG_PASSPHRASE` (even if empty) so the existing owner-only passphrase
file controls encryption. It also clears `PULUMI_ENABLE_STREAMING_JSON_PREVIEW`
so capture receives one JSON object. It forces
`PULUMI_IGNORE_AMBIENT_PLUGINS=true` so providers are selected from installed
plugins without ambient provider discovery on `PATH`.
Credentials, `TF_PLUGIN_CACHE_DIR`, private storage, the reviewed backend,
stack, inputs path and passphrase file remain available.
The helpers remove `BASH_ENV` before Bash starts so inherited startup code
cannot restore overrides after isolation.

```sh
# latchlane:lifecycle-helpers:begin
latchlane_tf() {
  env -u BASH_ENV bash -c '
    unset "${!TF_VAR_@}" "${!TF_CLI_ARGS@}" "${!TF_LOG@}" TF_REATTACH_PROVIDERS
    export TF_WORKSPACE=default TF_CLI_CONFIG_FILE=/dev/null
    exec "$@"
  ' latchlane-tf "$@"
}
latchlane_pulumi() {
  env -u BASH_ENV bash -c '
    unset PULUMI_SKIP_CONFIRMATIONS "${!PULUMI_OPTION_@}" PULUMI_ENABLE_STREAMING_JSON_PREVIEW
    unset PULUMI_CONFIG_PASSPHRASE "${!PULUMI_DEBUG_@}"
    export PULUMI_IGNORE_AMBIENT_PLUGINS=true
    export GOFLAGS=-mod=readonly GOWORK=off GOENV=off GO111MODULE=on
    exec "$@"
  ' latchlane-pulumi "$@"
}
# latchlane:lifecycle-helpers:end
```

Export `PULUMI_HOME` to the reviewed private absolute directory outside Git
containing the pinned installed provider plugin. Keep that same exported plugin
home and the same reviewed CLI and plugin versions through preview and update;
do not rely on a shell-dependent default home. Preserve `PATH` for the pinned
CLI and Go language tooling. Both capture and interactive update use the same
reviewed Go executable/toolchain. The helper forces nonempty `GOFLAGS=-mod=readonly`,
`GOWORK=off`, `GOENV=off` and `GO111MODULE=on` so inherited overlays, workspace
selection, persisted Go configuration and module-mode overrides cannot change
the reviewed build. Explicitly exported proxy, cache and toolchain settings
remain available. If needed settings previously came from a Goenv file, review
and re-export those values explicitly before using the helper; do not log them.
These controls bind the build to the reviewed module; they are not a complete
toolchain sandbox.

Before initializing a fresh Pulumi stack, set `PULUMI_BACKEND_DIR` to a new
absolute directory outside Git on private storage. Its parent must already
exist; setup resolves that parent physically before creating the final
directory. Create the owner-only backend **before** exporting its file URL or
running `stack init`:

```sh
# latchlane:pulumi-backend:begin
umask 077
: "${PULUMI_BACKEND_DIR:?Choose a new absolute external backend directory}" &&
PULUMI_BACKEND_URL=$(python3 - "$PULUMI_BACKEND_DIR" <<'PYBACKEND'
import pathlib, sys
backend = pathlib.Path(sys.argv[1])
if not backend.is_absolute():
    raise SystemExit('Backend path must be absolute; choose a new external directory.')
try:
    backend = backend.parent.resolve(strict=True) / backend.name
    backend.mkdir(mode=0o700)
except OSError:
    raise SystemExit('Cannot create backend; choose a new path with an existing writable parent. Do not change existing storage.')
print(backend.as_uri())
PYBACKEND
) &&
export PULUMI_BACKEND_URL
# latchlane:pulumi-backend:end
```

Stop if setup fails. This block refuses existing paths. For reuse of a reviewed
backend, the operator must first verify the exact directory, ownership, mode
0700 and deployment identity, then explicitly export its matching file URL
instead of running the creation block. Never chmod, delete or adopt unrelated
existing storage. Separately export `PULUMI_CONFIG_PASSPHRASE_FILE` pointing to
the **existing** owner-only passphrase file outside the backend; do not create
or overwrite an owner's passphrase file during setup. Retain the protected
stack config with that file for later lifecycle commands.

| Stage | Terraform | Pulumi Go |
| --- | --- | --- |
| Set private storage | Export an absolute external `TF_DATA_DIR`; set an absolute external `STATE` path and allocate a unique `PLAN` below because `-chdir` changes relative path resolution. This standalone deployment uses only the root state file in workspace `default`; do not create or select other workspaces. Keep all storage owner-only, with state, plans and backups on encrypted storage. | Complete the backend-directory setup above, export `PULUMI_CONFIG_PASSPHRASE_FILE` for the existing separate owner-only file, and export `LATCHLANE_IAC_INPUTS="$INPUTS"`. Retain the protected stack config. |
| Initialize | `latchlane_tf terraform -chdir="$TF_DIR" init -backend-config="path=$STATE"` | `latchlane_pulumi pulumi --cwd "$PULUMI_DIR" stack init --stack "$STACK" --secrets-provider passphrase` |
| Review | Run the isolated validation and planning block below. | Run the complete JSON capture and bootstrap review below. |
| After explicit authorization | Run the approved saved-plan hash guard below. | Run the approved JSON-review guard and interactive update below. Confirm only while its resource operations match the complete review and all bindings remain unchanged. |
| Read a public output | `latchlane_tf terraform -chdir="$TF_DIR" output -raw "$NAME"` | `latchlane_pulumi pulumi --cwd "$PULUMI_DIR" stack output "$NAME" --stack "$STACK"` |

For each planning attempt, allocate a fresh owner-only directory under the
private external working copy, including when retrying a review. Never reuse a
saved-plan path or overwrite earlier plans/receipts:

```sh
umask 077
PLAN_DIR=$(mktemp -d "$WORKDIR/plan.XXXXXXXX") &&
  PLAN="$PLAN_DIR/saved.tfplan" &&
  printf 'Saved plan path: %s\n' "$PLAN"
```

Run shared strict validation and planning together on the same immutable,
hash-bound snapshot. The arguments are the snapshot, working directory and
saved plan paths. The shared decoder accepts omitted optional inputs; the
helper ensures Terraform uses the same defaults. Use only the checked snapshot:
no additional variable files, automatic variable files in the working copy,
or command-line variable overrides.

```sh
# latchlane:terraform-plan:begin
latchlane_tf latchlane infra validate --inputs-file "$INPUTS" --json &&
(
  umask 077
  set -C
  test ! -e "$PLAN" && test ! -L "$PLAN" || exit 1
  if latchlane_tf terraform -chdir="$TF_DIR" plan -json -input=false -var-file="$INPUTS" -out="$PLAN" \
      >"$PLAN_DIR/plan.jsonl" 2>"$PLAN_DIR/plan.stderr"; then
    python3 - "$PLAN" "$PLAN_DIR/plan.success.sha256" <<'PYPLANSUCCESS'
import hashlib, pathlib, sys
try:
    digest = hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest()
    with pathlib.Path(sys.argv[2]).open('x') as receipt:
        receipt.write(digest + '\n')
except OSError:
    raise SystemExit('Plan capture failed; STOP. Keep diagnostics private.')
print('Plan captured privately; review ALL resource operations and complete bootstrap before approval.')
PYPLANSUCCESS
  else
    python3 - "$PLAN_DIR/plan.jsonl" <<'PYPLANFAIL'
import json, pathlib, sys
status = 'Planning failed; STOP. Keep diagnostics private.'
try:
    events = [json.loads(line) for line in pathlib.Path(sys.argv[1]).read_text().splitlines()]
    if any(not isinstance(event, dict) or not isinstance(event.get('type'), str) for event in events):
        raise ValueError()
    if any(event['diagnostic']['severity'] not in ('error', 'warning')
           for event in events if event['type'] == 'diagnostic'):
        raise ValueError()
    errors = [event['diagnostic'] for event in events
              if event.get('type') == 'diagnostic' and event['diagnostic']['severity'] == 'error']
    kinds = set()
    for diagnostic in errors:
        address, summary = diagnostic.get('address'), diagnostic.get('summary')
        if address == 'data.digitalocean_sizes.hub[0]':
            kinds.add('lookup')
        elif (address in (None, 'digitalocean_tag.hub[0]') and summary == 'Resource precondition failed' and
              diagnostic.get('range', {}).get('filename') == 'main.tf' and
              diagnostic.get('snippet', {}).get('context') == 'resource "digitalocean_tag" "hub"'):
            kinds.add('budget')
        else:
            kinds.add('unknown')
    if kinds == {'lookup'}:
        status = 'Unable to verify Droplet size lookup; STOP. Keep diagnostics private.'
    elif kinds == {'budget'}:
        status = 'Size availability, memory or monthly budget precondition failed; STOP. Keep diagnostics private.'
except (OSError, ValueError, TypeError, KeyError, AttributeError):
    pass
print(status, file=sys.stderr)
raise SystemExit(1)
PYPLANFAIL
  fi
)
# latchlane:terraform-plan:end
```

Failure means STOP, even if Terraform left a partial saved-plan file. Never
review or approve that file. Raw stdout/JSON diagnostics and stderr stay in the
fresh 0700 `PLAN_DIR` with 0600 files. A successful attempt alone creates
`plan.success.sha256`; keep that receipt beside the plan and never overwrite an
attempt. Unknown or malformed diagnostics produce only a generic public failure.

Review the saved Terraform plan before authorizing apply. Validated SSH public
keys are visible, but the locked DigitalOcean provider normalizes `user_data`
to a SHA-1 digest: the saved plan does **not** contain the complete bootstrap.
Render the full public bootstrap with Terraform console from the **same**
immutable reviewed source and hash-bound input snapshot. The following block
repeats strict preflight before console consumes `INPUTS`, decodes both JSON
string layers without trimming bytes or newlines, and requires the rendered
bytes' SHA-1 to equal the saved plan's Droplet `user_data`.

```sh
# latchlane:terraform-review:begin
latchlane_tf latchlane infra validate --inputs-file "$INPUTS" --json &&
(
  umask 077
  REVIEW=$(mktemp -d "$WORKDIR/bootstrap-review.XXXXXXXX") &&
  printf 'Review directory: %s\n' "$REVIEW" &&
  python3 - "$PLAN" "$REVIEW/plan.sha256" <<'PYHASH' &&
import hashlib, pathlib, sys
plan, receipt = map(pathlib.Path, sys.argv[1:])
digest = hashlib.sha256(plan.read_bytes()).hexdigest()
if digest != plan.with_name('plan.success.sha256').read_text().strip():
    raise SystemExit('Successful plan receipt missing or changed; STOP for fresh planning.')
receipt.write_text(digest + '\n')
PYHASH
  printf '%s\n' 'nonsensitive(jsonencode(local.cloud_init))' |
    latchlane_tf terraform -chdir="$TF_DIR" console -var-file="$INPUTS" \
      >"$REVIEW/console.json" 2>"$REVIEW/console.stderr" &&
  latchlane_tf terraform -chdir="$TF_DIR" show -json "$PLAN" \
    >"$REVIEW/plan.json" 2>"$REVIEW/plan.stderr" &&
  python3 - "$REVIEW" "$PLAN" <<'PY'
# latchlane:terraform-review-python:begin
import hashlib, json, pathlib, sys
review, saved = map(pathlib.Path, sys.argv[1:])
if hashlib.sha256(saved.read_bytes()).hexdigest() != (review / 'plan.sha256').read_text().strip():
    raise SystemExit('Saved plan changed during review; stop for fresh review.')
with (review / 'plan.json').open() as f:
    plan = json.load(f)
hubs = [r for r in plan['resource_changes']
        if r.get('address') == 'digitalocean_droplet.hub']
if len(hubs) != 1 or hubs[0].get('type') != 'digitalocean_droplet' or hubs[0].get('mode') != 'managed':
    raise SystemExit('Expected exactly one managed hub change; stop for fresh review.')
change = hubs[0]['change']
if 'after' not in change:
    raise SystemExit('Missing planned after value; stop for fresh review.')
actions, after = change.get('actions'), change.get('after')
if actions == ['delete']:
    if after is not None or not isinstance(change.get('before'), dict):
        raise SystemExit('Malformed deletion; stop for fresh review.')
    print('Delete-only hub plan: inspect ALL planned deletions; explicit teardown approval required.')
else:
    if actions not in (['create'], ['update'], ['no-op'], ['delete', 'create'], ['create', 'delete']):
        raise SystemExit('Unexpected hub actions; stop for fresh review.')
    if not isinstance(after, dict) or change.get('after_unknown', {}).get('user_data'):
        raise SystemExit('Missing or unknown bootstrap; stop for fresh review.')
    with (review / 'console.json').open() as f:
        bootstrap = json.loads(json.load(f)).encode('utf-8')
    if after.get('user_data') != hashlib.sha1(bootstrap).hexdigest():
        raise SystemExit('Bootstrap does not match saved plan; stop for fresh review.')
    (review / 'cloud-init.yaml').write_bytes(bootstrap)
    print('Bootstrap bytes match saved-plan provider digest; full review is required.')
# latchlane:terraform-review-python:end
PY
)
# latchlane:terraform-review:end
```

Each review attempt creates a new directory, even in the same working copy. Inspect **all** of the resulting
`cloud-init.yaml` in a trusted local editor for create, replacement or existing-hub
changes, together with the saved plan and
the recorded source, account and snapshot SHA-256, before authorizing apply.
Record the approved saved-plan SHA-256 from that review's `plan.sha256` receipt
with the approval and deployment identity, including its exact `PLAN` path.
Preserve those plan bytes. Recheck the original recorded source/input hashes
before apply, as well as the full bootstrap/provider digest during review.
Any mismatch or changed source or inputs requires fresh planning and review.
SHA-1 here only matches the provider representation; it does not replace the
SHA-256 snapshot/source binding. Bootstrap contains no private WireGuard
material. Keep raw plan JSON, console files and diagnostics in owner-only
deployment storage; do not paste them into logs or review conversations.

For an intentionally requested delete-only hub change, no bootstrap file is
produced. Inspect the entire saved plan, including **all** planned deletions and
retained resources, and obtain explicit teardown authorization for this unique
plan's SHA-256. The same approved-plan guard below is mandatory. A prior create
approval never authorizes deletion; never reuse its receipt.

Immediately before apply, set `APPROVED_PLAN_SHA256` to the **previously
recorded approved hash**, retrieved from the approval record. Do not derive
this expected value from the current plan at apply time. In the same shell,
run this guard against that exact approved path, only after explicit owner
authorization. Keep the plan private and immutable between check and dispatch:

```sh
# latchlane:terraform-apply:begin
: "${APPROVED_PLAN_SHA256:?Retrieve the recorded approved plan hash}" &&
python3 - "$PLAN" "$APPROVED_PLAN_SHA256" <<'PY' &&
import hashlib, pathlib, re, sys
try:
    expected = sys.argv[2]
    matches = re.fullmatch(r'[0-9a-f]{64}', expected) and (
        hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest() == expected)
except OSError:
    matches = False
if not matches:
    raise SystemExit('Approved plan missing or changed; STOP for fresh review and authorization.')
PY
  latchlane_tf terraform -chdir="$TF_DIR" apply "$PLAN"
# latchlane:terraform-apply:end
```

A changed or missing file means STOP, fresh planning, complete review and fresh
authorization. The plan hash binds all saved changes, including SSH allowlists
that can change without changing bootstrap bytes or the original input file.

Pulumi's text `--diff` preview abbreviates nested `userData` YAML. It cannot
support complete bootstrap approval by itself. Capture the actual evaluated
JSON preview in a fresh private directory on **every** attempt. Before starting,
set `INPUTS_SHA256` to the previously recorded input hash and `ACCOUNT_ID` to
the independently verified provider account identity. Set `PULUMI_HUB_URN` to
the exact expected Droplet URN for the reviewed stack/project: its form is
`urn:pulumi:STACK_NAME::latchlane::digitalocean:index/droplet:Droplet::hub`.
Use the stack's actual name, including for fully qualified stack selections.
Keep the reviewed source archive and extracted source immutable; verify them
against `SOURCE_SHA` before capture and again before update. The capture includes
unchanged resources so firewall-only maintenance still requires the evaluated
hub and its complete bootstrap. Preview and update bind
`LATCHLANE_IAC_INPUTS` to the checked absolute `INPUTS` path for each dispatch.
Never use a locally rendered template as a substitute for evaluated preview inputs.

```sh
# latchlane:pulumi-review:begin
(
  set -eu
  umask 077
  : "${SOURCE_SHA:?}" "${INPUTS_SHA256:?}" "${STACK:?}" "${ACCOUNT_ID:?}"
  : "${PULUMI_BACKEND_URL:?}" "${PULUMI_HUB_URN:?}"
  export SOURCE_SHA INPUTS_SHA256 STACK ACCOUNT_ID PULUMI_BACKEND_URL PULUMI_HUB_URN
  case "${INPUTS-}" in
    /*) ;;
    *) printf '%s\n' 'INPUTS must be an absolute checked snapshot path; STOP.' >&2; exit 1 ;;
  esac
  PULUMI_REVIEW=$(mktemp -d "$WORKDIR/pulumi-review.XXXXXXXX")
  printf 'Pulumi review directory: %s\n' "$PULUMI_REVIEW"
  LATCHLANE_IAC_INPUTS="$INPUTS" latchlane_pulumi pulumi --cwd "$PULUMI_DIR" preview --json --diff --show-sames --stack "$STACK" \
    >"$PULUMI_REVIEW/preview.json" 2>"$PULUMI_REVIEW/preview.stderr"
  python3 - "$PULUMI_REVIEW" "$INPUTS" <<'PYPULUMI'
# latchlane:pulumi-review-python:begin
import hashlib, json, os, pathlib, re, sys
review, inputs = map(pathlib.Path, sys.argv[1:])
bindings = {k: os.environ[k] for k in ('SOURCE_SHA', 'INPUTS_SHA256', 'STACK',
            'ACCOUNT_ID', 'PULUMI_BACKEND_URL', 'PULUMI_HUB_URN')}
if any(not v for v in bindings.values()) or not re.fullmatch(r'[0-9a-f]{64}', bindings['INPUTS_SHA256']):
    raise SystemExit('Missing review bindings; STOP.')
if hashlib.sha256(inputs.read_bytes()).hexdigest() != bindings['INPUTS_SHA256']:
    raise SystemExit('Inputs changed; STOP for fresh review.')
kind = 'digitalocean:index/droplet:Droplet'
urn = bindings['PULUMI_HUB_URN']
if not re.fullmatch(r'urn:pulumi:[^:]+::latchlane::' + re.escape(kind) + r'::hub', urn):
    raise SystemExit('Unexpected hub identity; STOP.')
preview = json.loads((review / 'preview.json').read_bytes())
steps = preview['steps']
hubs = [s for s in steps if s.get('urn') == urn or
        s.get('newState', {}).get('type') == kind or s.get('oldState', {}).get('type') == kind]
if len(hubs) != 1 or hubs[0].get('urn') != urn:
    raise SystemExit('Expected exactly one evaluated hub; STOP.')
hub = hubs[0]
state = hub.get('newState', {})
if hub.get('op') not in ('create', 'update', 'same', 'replace', 'create-replacement') or state.get('type') != kind or state.get('urn') != urn or state.get('custom') is not True:
    raise SystemExit('Unexpected evaluated hub shape; STOP.')
bootstrap = state.get('inputs', {}).get('userData')
if not isinstance(bootstrap, str) or not bootstrap.startswith('#cloud-config\n'):
    raise SystemExit('Missing complete evaluated bootstrap; STOP.')
(review / 'cloud-init.yaml').write_bytes(bootstrap.encode('utf-8'))
receipt = {'bindings': bindings, 'files': {name: hashlib.sha256((review / name).read_bytes()).hexdigest()
           for name in ('preview.json', 'cloud-init.yaml')}}
(review / 'review.json').write_text(json.dumps(receipt, sort_keys=True) + '\n')
print('Complete evaluated bootstrap captured; inspect all bootstrap bytes and the full resource plan privately.')
# latchlane:pulumi-review-python:end
PYPULUMI
)
# latchlane:pulumi-review:end
```

Failure means STOP; preserve diagnostics privately and start a new review
directory on retry. Inspect **all** `cloud-init.yaml` bytes in a trusted editor
and the **entire** `preview.json` resource plan (including firewall, key,
replacement and deletion operations). Keep JSON, bootstrap, receipts and
stderr outside Git in 0700 directories with 0600 files. They may contain public
identities; do not paste payloads into logs. Record SHA-256 of `review.json`
with explicit owner approval, its exact directory, both file hashes and all
bindings. A hash receipt proves byte identity, not approval or account identity.

Before the interactive update, set `PULUMI_REVIEW` to that approved directory and
`APPROVED_PULUMI_REVIEW_SHA256` to the hash retrieved from the approval record.
Reverify the immutable source and provider account, and export the same recorded
bindings. Run the guard and update together:

```sh
# latchlane:pulumi-update:begin
: "${APPROVED_PULUMI_REVIEW_SHA256:?Retrieve the approved receipt hash}" &&
python3 - "$PULUMI_REVIEW" "$INPUTS" "$APPROVED_PULUMI_REVIEW_SHA256" <<'PYPULUMIGUARD' &&
# latchlane:pulumi-update-python:begin
import hashlib, json, os, pathlib, re, sys
review, inputs = map(pathlib.Path, sys.argv[1:3])
expected = sys.argv[3]
if not inputs.is_absolute():
    raise SystemExit('INPUTS must be an absolute checked snapshot path; STOP.')
raw = (review / 'review.json').read_bytes()
if not re.fullmatch(r'[0-9a-f]{64}', expected) or hashlib.sha256(raw).hexdigest() != expected:
    raise SystemExit('Approval receipt changed; STOP for fresh review and authorization.')
receipt = json.loads(raw)
if any(os.environ.get(k) != v for k, v in receipt['bindings'].items()):
    raise SystemExit('Deployment bindings changed; STOP for fresh review and authorization.')
if hashlib.sha256(inputs.read_bytes()).hexdigest() != receipt['bindings']['INPUTS_SHA256']:
    raise SystemExit('Inputs changed; STOP for fresh review and authorization.')
if set(receipt['files']) != {'preview.json', 'cloud-init.yaml'} or any(
        hashlib.sha256((review / name).read_bytes()).hexdigest() != digest
        for name, digest in receipt['files'].items()):
    raise SystemExit('Reviewed bytes changed; STOP for fresh review and authorization.')
# latchlane:pulumi-update-python:end
PYPULUMIGUARD
  LATCHLANE_IAC_INPUTS="$INPUTS" latchlane_pulumi pulumi --cwd "$PULUMI_DIR" up --diff --stack "$STACK"
# latchlane:pulumi-update:end
```

Confirm interactively only while all bindings and source remain unchanged and
the resource operations match the complete approved JSON plan. The abbreviated
interactive bootstrap display is insufficient for bootstrap review. Any change
to source, inputs, stack, backend, account, evaluated bootstrap or resource plan
requires a fresh complete JSON capture, inspection and explicit approval. Keep
plugin and CLI versions pinned through review and update. This capture is not
a saved Pulumi execution plan and cannot freeze provider state between commands.

The SSH variable remains sensitive, and malformed `-var` expression diagnostics
are redacted. Terraform can echo malformed **var-file source lines** in text
and JSON diagnostics despite that sensitivity. The shared strict preflight
must succeed immediately before **every** Terraform invocation consuming
`INPUTS`, including console rendering, using the same immutable snapshot.
Do not invoke Terraform directly on unchecked input files.

Never add `--yes` or `--skip-preview`: the [pinned Pulumi update command](https://github.com/pulumi/pulumi/blob/v3.263.0/pkg/cmd/pulumi/operations/up.go)
can also skip confirmation through the inherited environment, which the helper
clears. Record Terraform workspace `default` alongside the state path as part of
the reviewed deployment identity.

## Existing-target action inspection

Use the lifecycle helpers above for all commands in this section as well.
For new targets, complete the saved-plan/bootstrap review above in addition to
the action inspection below. Existing targets have no bootstrap to capture.

Before Terraform plan, validate the original JSON through the shared strict
decoder. This state-independent command returns the original byte hash and all
effective public inputs (including defaults). Use protected external paths and
`umask 077`; retain the validation record unchanged. Choose `$EFFECTIVE_INPUTS`
as a new external file ending in `.tfvars.json`:

```sh
umask 077
latchlane infra validate-inputs --inputs "$INPUTS" --json > "$INPUTS_VALIDATION" &&
python3 -I -c 'import hashlib,json,sys; assert hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest() == json.load(open(sys.argv[2]))["inputs_sha256"]' "$INPUTS" "$INPUTS_VALIDATION" &&
python3 -I -c 'import json,sys; json.dump(json.load(open(sys.argv[1]))["effective_inputs"],open(sys.argv[2],"x"))' "$INPUTS_VALIDATION" "$EFFECTIVE_INPUTS" &&
latchlane_tf terraform -chdir="$TF_DIR" plan -input=false -var-file="$EFFECTIVE_INPUTS" -out="$PLAN" &&
python3 -I -c 'import hashlib,json,sys; assert hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest() == json.load(open(sys.argv[2]))["inputs_sha256"]' "$INPUTS" "$INPUTS_VALIDATION" &&
latchlane_tf terraform -chdir="$TF_DIR" show -json "$PLAN" > "$PLAN_JSON" &&
python3 "$WORKDIR/infra/digitalocean/host/inspect-actions.py" --engine terraform \
  --target "$TARGET" --recorded-target "$RECORDED_TARGET" \
  --inputs "$INPUTS" --validation "$INPUTS_VALIDATION" "$PLAN_JSON"
```

The comparison binds validation to the original hashed input before planning.
The complete effective file prevents omitted values inheriting `TF_VAR_*`.
The inspector compares every saved-plan variable to the approved effective
values, rejecting auto-variable files, environment or extra CLI overrides. Retain both
validation record and original inputs with source, binary, saved-plan and JSON hashes.
Use an owner-only immutable input copy throughout; reject any hash change.
Native module validation preserves primitive kinds for name, ID, tags, size and budget.
Original input files are limited to 64 KiB and must be regular files with no final symlink.
Validation records allow 1 MiB; saved plans and previews allow 32 MiB. Local
readers enforce these limits while reading, including growing files.
The strict precheck additionally rejects unknown/duplicate JSON fields and raw
lexical forms that Terraform cannot observe.
No provider or managed validation resources are added.

For Pulumi, its shared decoder validates inputs during preview. Before capture,
verify the deployment's recorded original input hash, immutable target and stack
URN against the selected stack and `$INPUTS`. Set `$SELECTED_STACK_URN` to the
independently verified selected stack URN; it must match the recorded identity.
Retain these in the external
owner-only approval record, with `inputs_sha256`, `target`, `stack_urn` and
`artifact_sha256` (the hash of the exact captured preview added for review).
Do not regenerate the original input/target record from current flags. An input
change requires separate approval updating that record. Capture full inventory:

```sh
(
umask 077
check_pulumi_binding() {
python3 -I - "$APPROVAL_RECORD" "$INPUTS" "$TARGET" "$RECORDED_TARGET" "$SELECTED_STACK_URN" <<'PYHASH'
import hashlib, json, re, sys
from pathlib import Path
record, inputs = map(Path, sys.argv[1:3])
binding = json.loads(record.read_bytes())
assert binding["target"] == sys.argv[3] == sys.argv[4]
assert isinstance(binding["stack_urn"], str) and binding["stack_urn"].startswith("urn:pulumi:")
assert binding["stack_urn"] == sys.argv[5]
approved = binding["inputs_sha256"]
assert re.fullmatch(r"[a-f0-9]{64}", approved)
assert hashlib.sha256(inputs.read_bytes()).hexdigest() == approved
PYHASH
}
latchlane infra validate-inputs --inputs "$INPUTS" --json > "$INPUTS_VALIDATION" &&
test "$LATCHLANE_IAC_INPUTS" = "$INPUTS" &&
check_pulumi_binding &&
latchlane_pulumi pulumi --cwd "$PULUMI_DIR" preview --json --show-sames --show-reads --stack "$STACK" > "$PLAN_JSON" &&
check_pulumi_binding
)
```

After successful capture, review the hash and update the approval record before
inspection. Stop if capture or binding verification failed.

```sh
# Review the capture hash and add artifact_sha256 to the protected approval record.
# Preserve its original inputs_sha256, target and stack_urn. Then inspect:
python3 "$WORKDIR/infra/digitalocean/host/inspect-actions.py" --engine pulumi \
  --target "$TARGET" --recorded-target "$RECORDED_TARGET" \
  --inputs "$INPUTS" --validation "$INPUTS_VALIDATION" --approval-record "$APPROVAL_RECORD" "$PLAN_JSON"
```

Keep these artifacts owner-only (`umask 077`). Inspect and hash them before
requesting approval. Terraform inspection binds every saved-plan variable to
the shared decoder's effective values, the supported format and immutable
recorded target. Neither inspector proves account,
backend identity, cloud freshness or operator approval. Pulumi inspection requires
the recorded input hash/target, captured artifact hash and stack URN binding, and
checks the full step inventory against its operation summary. Missing unchanged
records block inspection; retain the exact record and capture for approval.
Pulumi apply produces a fresh preview; stop if it differs from the reviewed one.

Terraform local state is plaintext. Pulumi encrypts secret values while file
permissions and disk encryption protect stack metadata. Keep the same reviewed
source, inputs, backend and account through deployment. Inspect saved-plan/preview JSON actions with `host/inspect-actions.py` and
privately verify account/backend/recorded target; abort on any delete/replace,
unexpected resource or target mismatch. Require fresh explicit
authorization for changes, replacements and destruction. After a partial
deployment, retain state and reconcile the provider resources with the same
engine before proceeding.

For target=new, the current size, availability and monthly budget gate applies
to every plan or preview, including firewall-only maintenance of a managed hub.
Target=existing reads only its ID and does not evaluate the new-host spend gate. If its size
is unavailable or exceeds the approved budget, maintenance planning is blocked.
Do not raise the budget or bypass spend approval to recover access. With
explicit owner authorization, use the provider control panel or `doctl` to
update only the reviewed dedicated firewall's SSH rule to the narrow, currently
observed admin CIDR. Preserve all other rules, tags and attachments; never
automatically broaden access or delete firewalls. A known-good SSH session or
the [Recovery Console procedure](../../docs/solo-quickstart.md) can address guest
access as applicable, but a guest console cannot repair provider-side cloud
firewall rules. Record any authorized recovery change and reconcile it back
into the reviewed inputs and IaC. Admin key/bootstrap reconciliation can
replace the hub; follow the quickstart's owner-authorized replacement recovery,
preserving CLI state and leases and reinstalling the current hub and client
profiles for the new endpoint. Temporary in-guest key repairs are drift, not
future bootstrap access. Stop before later changes until the replacement plan
has been inspected and explicitly authorized. When the gate can pass, obtain a fresh plan
or preview and explicit authorization before applying the reconciled change.

After an out-of-band firewall edit, Pulumi needs an explicit drift review:
ordinary preview/up use the checkpoint by default. Restoring desired SSH CIDRs
to their original inputs can appear unchanged while the live rule still differs.
[Pulumi refresh](https://www.pulumi.com/docs/iac/concepts/state-and-backends/#refreshing-state)
reads live resources; an approved refresh changes checkpoint state, not cloud
resources. Keep the same reviewed helper, account, backend, stack and source.
Run this read-only drift check in a fresh private attempt directory:

```sh
# latchlane:pulumi-drift:begin
(
  set -eu
  umask 077
  : "${WORKDIR:?}" "${PULUMI_DIR:?}" "${STACK:?}"
  if ! PULUMI_DRIFT=$(mktemp -d "$WORKDIR/pulumi-drift.XXXXXXXX" 2>/dev/null); then
    printf '%s\n' 'Pulumi drift check failed; STOP for private review.' >&2
    exit 1
  fi
  if ! latchlane_pulumi pulumi --cwd "$PULUMI_DIR" refresh --preview-only --diff --stack "$STACK" \
    >"$PULUMI_DRIFT/refresh.stdout" 2>"$PULUMI_DRIFT/refresh.stderr"; then
    printf '%s\n' 'Pulumi drift check failed; STOP for private review.' >&2
    exit 1
  fi
)
# latchlane:pulumi-drift:end
```

Privately inspect the new attempt's captured diff and diagnostics; keep its
directory 0700 and files 0600. Never publish provider bodies, raw JSON, traces
or credentials. Failure or unexpected resources/identity changes mean STOP.
A successful preview-only check does not authorize or perform state mutation.
Only after explicit owner review and authorization of the matching observed
state, run `latchlane_pulumi pulumi --cwd "$PULUMI_DIR" refresh --diff --stack "$STACK"`
in a private interactive terminal. Inspect its interactive preview and approve
only if it matches the reviewed drift; otherwise stop. Never add `--yes` or
`--skip-preview`. Keep any retained diagnostics in a fresh 0700 attempt directory
with 0600 files, and report failures publicly only as
`Pulumi refresh failed; STOP for private review.` No cloud update is authorized
by refresh approval.

After successful approved checkpoint refresh, invalidate all old review
receipts. Recapture the full JSON preview and complete evaluated bootstrap using
the procedure above, recheck all immutable account/backend/stack/source/input
bindings and obtain fresh approval before any update. After reconciliation,
repeat the live firewall checks below: exact public SSH allowlist, status,
empty pending changes, exclusive tag membership and all Droplet attachments.
Do this for existing hubs as well as before first enrollment; a checkpoint or
successful update alone does not prove the live policy.

Outputs are strings named `hub_public_ipv4`, `hub_endpoint`, `droplet_id`,
`firewall_id`, and `overlay_hub_address`. Follow the hub and phone enrollment
steps in the [solo quickstart](../../docs/solo-quickstart.md).

For new targets, before enrollment or config transfer, list **all** firewalls attached to the
returned Droplet:

```sh
doctl compute firewall list-by-droplet "$DROPLET_ID" --output json
```

Require exactly one attachment, the reviewed dedicated `firewall_id`.
An additional attachment means STOP for explicit owner reconciliation; never
automatically delete a firewall or apply changes. DigitalOcean combines allow
rules across attached firewalls, with deny rules taking precedence. This
module's dedicated firewall has no explicit deny rules to constrain a broader
allow on another firewall. See the [rule action documentation](https://docs.digitalocean.com/products/networking/firewalls/how-to/configure-rules/)
and [list-by-droplet reference](https://docs.digitalocean.com/reference/doctl/reference/compute/firewall/list-by-droplet/).

The operator must also read the returned
`firewall_id` (for example, `doctl compute firewall get "$FIREWALL_ID" --output json`)
and verify attachment to the returned `droplet_id`, including the Droplet's
actual membership in the exclusive hub tag. Require status `succeeded`, empty
`pending_changes`, and exactly the reviewed public SSH CIDRs on TCP 22 and
WireGuard inbound rule on UDP 51820. Do not infer attachment from a successful
apply: the [pinned provider create path](https://raw.githubusercontent.com/digitalocean/terraform-provider-digitalocean/v2.109.0/digitalocean/firewall/resource_firewall.go)
reads status without waiting for the subsequently tagged Droplet. The
[doctl firewall reference](https://docs.digitalocean.com/reference/doctl/reference/compute/firewall/get/)
describes status and pending changes. Failed, waiting, pending or mismatched
results mean STOP and explicit operator reconciliation; never automatically apply.

## Offline verification

Install GNU `sha256sum` on `PATH` for the rendered firewall lifecycle checks
(including support for `-c --status`). Run the same offline gate as CI from the
project root. Terraform initialization downloads the locked provider. This gate and its parity subprocesses ignore
both inherited and default Terraform CLI configuration, including development
overrides, and clear `TF_REATTACH_PROVIDERS`; use `TF_PLUGIN_CACHE_DIR` for an
optional provider cache. Full-byte Terraform mock input / Pulumi mock monitor
parity does not exercise real-provider normalization. The opt-in
parity gate also runs the locked real provider against a GET-only loopback
size fixture and compares the saved-plan digest with exact console-rendered
bootstrap bytes. It uses a synthetic token, no cloud API and no apply.

Existing mode uses a credential-free mocked Terraform apply to
inspect resolved data in `test_state`; this owns zero managed resources.

```sh
bash infra/digitalocean/verify-offline.sh
```

The gate forces module mode, read-only module resolution, and disables Go
workspaces and persisted Go environment files. Review private Go environment
file proxy, cache, and toolchain settings and explicitly export any needed
values before running it; explicitly exported values are preserved.


Shared host assets are listed in `host/assets.json`; Go embeds and Terraform
reads the same files. Both paths use only `inet latchlane` and a restricted
routine wrapper. New cloud-init disables metadata-key import and maps the one
provisioning SSH registration to the distinct owner key. It grants full sudo
only to `latchlane-owner`. Routine admin never receives that key or full sudo.
Cloud-init is capped below 60 KiB. Existing mode renders no user_data and never
runs an IaC provisioner. See [Linux peers](../../docs/linux-peers.md) for Spark
wg-quick and Deck NetworkManager import with autoconnect off.

## Disposable guest acceptance

The separately approved, marked disposable VM gate runs through the active stock
owner SSH session with sudo. Select one Docker backend on each fresh VM:

```sh
LATCHLANE_HOST_INTEGRATION=1 LATCHLANE_DOCKER_BACKEND=nftables \
  PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s infra/digitalocean/host/tests -p 'test_host_integration.py'
```

The nftables entry runs `test_native_lifecycle`, whose six named phases cover
installation, membership/revocation, sudo denials, policy failure, SSH hardening
and real Docker relay/coexistence in order. The separate `iptables` entry runs
`test_00_classic_conflict_before_install`; the other scenario skips in each entry.
NoCloud boot remains the separate `test_newhost_boot.py` gate. Default offline
discovery skips these three scenarios; it does not establish live acceptance.

Offline Go bootstrap tests require `python3` on PATH for the mandatory WireGuard grammar proof. The cloud-init schema check additionally uses installed schema libraries when available.

New hosts retain the foundation fail-closed forwarding lifecycle in a dedicated
`inet latchlane_foundation` guard table. Its digest-bound atomic reload replaces
only that guard, preserving the shared `inet latchlane` policy and foreign tables.
The guard defaults forwarding to drop; its systemd lifecycle disables forwarding
on failure or stop. Existing hosts use only the shared claimed table and never
install this new-host guard or alter global loaders.
